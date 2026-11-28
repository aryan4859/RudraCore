// xhci: the USB input driver, an ordinary program like the PS/2 one.
//
// It can only touch what init gave it:
//   handle 1: the USB host controller (PCI device: xHCI)
//   handle 2: its interrupt line, when the line is usable
//   handle 3: a channel to send input events on (handle 2 when there is no
//             usable interrupt line: the driver then polls)
//
// It drives an xHCI host controller (every USB port on machines from about
// 2012 on): brings it up, finds the devices on its ports and, for HID
// keyboards and mice that speak the boot protocol (nearly all of them),
// turns their reports into the same input events the PS/2 driver sends, so
// KamalShell needs no changes. Not supported yet: hubs behind hubs,
// super-speed (USB 3) devices, and mice without a boot protocol.
//
// The controller is memory-mapped (BAR 0) and works through rings of
// Transfer Request Blocks in the driver's own DMA memory:
//   - one command ring, rung through doorbell 0
//   - one event ring, where the controller reports back
//   - per device: an ep0 ring for control transfers, and one for the
//     interrupt IN endpoint the device reports through
// Everything lives in one shared-memory object whose physical addresses the
// kernel hands out (SYS_DMA_ADDRESS: through the IOMMU when there is one).

#include <kapala/channel.h>
#include <kapala/protocol/input.h>
#include <kapala/sys.h>
#include <kapala/text.h>

extern "C" void* memcpy(void* dest, void const* src, unsigned long n);
extern "C" void* memset(void* dest, int value, unsigned long n);

using namespace Kapala;
using Protocol::InputEvent;
using Protocol::InputType;

namespace {

constexpr Sys::Handle DEVICE = 1;

using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned;
using u64 = unsigned long;

constexpr u64 PAGE = 4096;

// Where input events go (the PS/2 driver's channel, or rather init's
// send-only duplicate of it). Set by main; read by the report handlers.
Channel* eventsChannel = nullptr;

// MARK: xHCI registers (offsets from BAR 0, which the base pointers come from)

// Capability registers.
constexpr u64 HCSPARAMS1 = 0x04; // MaxSlots 7:0, MaxIntrs 18:8, MaxPorts 31:24
constexpr u64 HCSPARAMS2 = 0x08; // MaxScratchpadBufs 31:27
constexpr u64 HCCPARAMS1 = 0x10; // bit 0: 64-bit addressing (AC64)
constexpr u64 REG_DBOFF = 0x14;  // doorbell array, bits 31:2
constexpr u64 REG_RTSOFF = 0x18; // runtime registers, bits 31:4

// Operational registers.
constexpr u64 OP_USBCMD = 0x00;
constexpr u64 OP_USBSTS = 0x04;
constexpr u64 OP_PAGESIZE = 0x08;
constexpr u64 OP_CRCR = 0x18;
constexpr u64 OP_DCBAAP = 0x30;
constexpr u64 OP_CONFIG = 0x38;
constexpr u64 OP_PORTSC = 0x400; // + 0x10 per port, port numbers from 1

constexpr u32 USBCMD_RUN = 1 << 0, USBCMD_RESET = 1 << 1, USBCMD_INTERRUPTS = 1 << 2;
constexpr u32 USBSTS_HALTED = 1 << 0, USBSTS_NOT_READY = 1 << 11;

constexpr u32 PORTSC_CONNECT = 1 << 0, PORTSC_ENABLED = 1 << 1, PORTSC_RESET = 1 << 4;
constexpr u32 PORTSC_SPEED = 0xF << 10;
constexpr u32 PORTSC_ALL_CHANGES = 0x7F << 17; // connect..change bits, write-1-to-clear

// Runtime registers (interrupter 0).
constexpr u64 RT_IMAN = 0x20, RT_ERSTSZ = 0x28, RT_ERSTBA = 0x30, RT_ERDP = 0x38;
constexpr u32 IMAN_PENDING = 1 << 0, IMAN_ENABLED = 1 << 1;
constexpr u32 ERDP_HANDLER_BUSY = 1 << 3;

// Transfer Request Blocks: 16 bytes each, on 16-byte-aligned rings.
struct Trb {
    u64 parameter;
    u32 status;
    u32 control;
};
static_assert(sizeof(Trb) == 16);

constexpr u32 TRB_CYCLE = 1 << 0, TRB_TOGGLE_CYCLE = 1 << 1, TRB_SHORT_PACKET_OK = 1 << 2;
constexpr u32 TRB_IOC = 1 << 5, TRB_IMMEDIATE = 1 << 6, TRB_IN = 1 << 16;
constexpr u32 TRB_BLOCK_ADDRESS = 1 << 9; // Address Device: keep address 0

constexpr u32 TRB_NORMAL = 1, TRB_SETUP = 2, TRB_DATA = 3, TRB_STATUS = 4, TRB_LINK = 6;
constexpr u32 TRB_ENABLE_SLOT = 9, TRB_DISABLE_SLOT = 10, TRB_ADDRESS_DEVICE = 11;
constexpr u32 TRB_CONFIGURE_ENDPOINT = 12;
constexpr u32 EVENT_TRANSFER = 32, EVENT_COMMAND_COMPLETE = 33, EVENT_PORT_CHANGE = 34;

// Completion codes this driver can meet. Everything but success (and a
// short packet, which a smaller-than-asked read is) just gets another try.
constexpr u32 CC_SUCCESS = 1, CC_SHORT_PACKET = 13;
u32 completionCode(Trb volatile& trb) { return trb.status >> 24; }

// Contexts are 32 bytes. An input context is an Input Control Context (drop
// flags in dword 0, add flags in dword 1) followed by a slot context and
// endpoint contexts, numbered by DCI: 1 is ep0, then 2*ep (OUT) and
// 2*ep + 1 (IN). A device context is a slot context and endpoint contexts.
constexpr u32 CTX_SIZE = 32;
constexpr u32 CTX_SLOT = CTX_SIZE;
constexpr u32 CTX_EP(u32 dci) { return CTX_SIZE + CTX_SIZE * dci; }
constexpr u32 EP_CONTROL = 4 << 3, EP_INTERRUPT_IN = 7 << 3, EP_CERR = 3;
// Endpoint context: dword 0 interval is bits 23:16; dword 1 holds CErr, the
// type, and the maximum packet size in bits 31:16.

// USB requests.
constexpr u8 REQUEST_GET_DESCRIPTOR = 6, REQUEST_SET_CONFIGURATION = 9, REQUEST_SET_PROTOCOL = 11;
constexpr u8 DESCRIPTOR_DEVICE = 1, DESCRIPTOR_CONFIGURATION = 2;

constexpr u32 MAX_DEVICES = 8;
constexpr u32 MAX_PORTS = 32;
constexpr u32 EVENT_RING = 256;

// The driver's DMA memory, by page:
constexpr u32 PAGE_DCBAA = 0;  // the device context base address array
constexpr u32 PAGE_COMMAND = 1;    // the command ring
constexpr u32 PAGE_EVENTS = 2;     // the event ring
constexpr u32 PAGE_EXTRA = 3;      // event ring segment table, report buffers
constexpr u32 PAGE_SETUP = 4;       // control transfer scratch
constexpr u32 PAGE_CONFIGURATION = 5;
constexpr u32 PAGE_DEVICE = 6;      // 4 per device: input ctx, device ctx, ep rings
constexpr u32 POOL_PAGES = PAGE_DEVICE + 4 * MAX_DEVICES;

// MARK: The driver

// A TRB ring this driver produces on and the controller consumes. The last
// TRB links back to the start and toggles the cycle state so the ring can
// wrap (the controller follows it on its own, one TD at a time).
struct Ring {
    Trb volatile* trbs = nullptr;
    u64 physical = 0;
    u32 count = 0;
    u32 enqueue = 0;
    bool cycle = true;

    void init(Trb volatile* t, u64 p, u32 c) {
        trbs = t;
        physical = p;
        count = c;
        enqueue = 0;
        cycle = true;
        for (u32 i = 0; i < c; i++) { // a reused ring must not leave old TRBs behind
            trbs[i].parameter = 0;
            trbs[i].status = 0;
            trbs[i].control = 0;
        }
    }

    // The next TRB to fill; `cycle` by then says which state to mark it with.
    Trb volatile* produce() {
        if (enqueue == count - 1) { // the link TRB's slot
            trbs[enqueue].parameter = physical;
            trbs[enqueue].status = 0;
            trbs[enqueue].control = (cycle ? TRB_CYCLE : 0) | TRB_LINK << 10 | TRB_TOGGLE_CYCLE;
            cycle = !cycle;
            enqueue = 0;
        }
        return &trbs[enqueue++];
    }
};

struct Device {
    bool present = false;
    bool shift = false;
    bool reported = false; // the first report has come in (logged once)
    u8 slot = 0, port = 0, speed = 0;
    u8 kind = 0; // 1 keyboard, 2 mouse
    u8 endpoint = 0, interval = 0, maxPacket = 0;
    Ring control;  // ep0
    Ring reports;  // the interrupt IN endpoint
    u8* report = nullptr;
    u64 reportPhysical = 0;
    u8 previous[8] = {}; // the last keyboard report, to tell releases
};

// HID usage codes to PC scancode set 1 (what the input protocol speaks).
// 0: no equivalent. The block of keys that scancode set 1 prefixes with
// 0xE0 (arrows, and the block above them) carries 0x80, this OS's
// convention for them.
constexpr u8 USAGE_TO_SET1[0x68] = {
    0,    0,    0,    0,    0x1E, 0x30, 0x2E, 0x20, // a b c d
    0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, // e f g h i j k l
    0x32, 0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, // m n o p q r s t
    0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C, 0x02, 0x03, // u v w x y z 1 2
    0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, // 3 4 5 6 7 8 9 0
    0x1C, 0x01, 0x0E, 0x0F, 0x39, 0x0C, 0x0D, 0x1A, // enter esc back tab space - = [
    0x1B, 0x2B, 0x00, 0x27, 0x28, 0x29, 0x33, 0x34, // ] \ (intl ;) ' ` , .
    0x35, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, // / caps F1..F4
    0x41, 0x42, 0x43, 0x57, 0x58, 0x00, 0x46, 0x00, // F5..F10 F11 F12 prtsc scroll pause
    0xD2, 0xC7, 0xC9, 0xD3, 0xCF, 0xD1, 0xCD, 0xCB, // insert home pgup delete end pgdn right left
    0xD0, 0xC8, 0x45, 0x35, 0x37, 0x4A, 0x4E, 0x1C, // down up numlock k/ k* k- k+ kenter
    0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, // keypad 1..9
    0x49, 0x52, 0x53, 0x56, 0x00, 0x00, 0x00, 0x00, // keypad 0 . (international)
};

// US layout by scancode set 1, like the PS/2 driver's tables.
constexpr char KEY_NORMAL[] =
    "\0\x1b" "1234567890-=" "\b\t" "qwertyuiop[]" "\n\0" "asdfghjkl;'`" "\0\\" "zxcvbnm,./" "\0*\0 ";
constexpr char KEY_SHIFTED[] =
    "\0\x1b" "!@#$%^&*()_+" "\b\t" "QWERTYUIOP{}" "\n\0" "ASDFGHJKL:\"~" "\0|" "ZXCVBNM<>?" "\0*\0 ";
constexpr unsigned long KEY_TABLE_SIZE = sizeof(KEY_NORMAL) - 1;

class Host {
public:
    bool start();
    void scanPorts();
    void poll();
    Sys::Handle irqHandle = 0;

private:
    u32 read32(u64 offset) const { return *reinterpret_cast<u32 volatile*>(_registers + offset); }
    void write32(u64 offset, u32 value) const { *reinterpret_cast<u32 volatile*>(_registers + offset) = value; }
    u64 read64(u64 offset) const { return u64{read32(offset)} | u64{read32(offset + 4)} << 32; }
    void write64(u64 offset, u64 value) const {
        write32(offset, static_cast<u32>(value));
        write32(offset + 4, static_cast<u32>(value >> 32));
    }

    u64 portRegister(u32 port) const { return _operational + OP_PORTSC + 0x10 * (port - 1); }
    u32 portRead(u32 port) const { return read32(portRegister(port)); }
    void portWrite(u32 port, u32 value) const { write32(portRegister(port), value); }

    void commandDoorbell() const { write32(_doorbells, 0); } // (the value is always 0)
    void doorbell(u8 slot, u8 dci) const { write32(_doorbells + 4 * slot, dci); }

    u8* pool(u32 page) const { return _memory + page * PAGE; }
    u64 poolPhysical(u32 page) const { return _physical + page * PAGE; }

    bool fail(char const* why);
    bool command(u64 parameter, u32 control, u32& completion);
    bool control(Device& device, u8 requestType, u8 request, u16 value, u16 index, u16 length, u16& transferred);
    bool readDescriptor(Device& device, u8 type, u16 length, u8* out);
    bool resetPort(u32 port);
    bool connect(u32 port, u32 portStatus);
    void disconnect(Device& device);

    void processEvents();
    void waitCommand(u64 trbAddress, u32& completion, u8& slotId);
    void queueReport(Device& device);
    void handleReport(Device& device);
    void sendKey(Device& device, u8 scancode, bool pressed);

    Device& deviceForSlot(u8 slot);

    u8 volatile* _registers = nullptr;
    u64 _operational = 0, _runtime = 0, _doorbells = 0;
    u32 _slots = 0, _ports = 0, _scratchpads = 0;
    u8* _memory = nullptr;
    u64 _physical = 0;

    Ring _command;
    Trb volatile* _events = nullptr;
    u64 _eventsPhysical = 0;
    u32 _eventIndex = 0;
    bool _eventCycle = true;

    Device _devices[MAX_DEVICES] = {};
    u8 _lastSlotId = 0; // from the last command's completion event

    // The latest answers on the event ring. Transfer events for a device's
    // interrupt endpoint are handled at once (they carry input); commands
    // and ep0 transfers are remembered here for whoever waits for them.
    struct {
        u64 trb = 0;
        u32 completion = 0;
        u8 slotId = 0;
    } _commandResult;
    struct {
        u32 completion = 0, residual = 0;
        u8 slotId = 0, endpoint = 1;
        unsigned long sequence = 0;
    } _transferResult;

    bool _portChanged[MAX_PORTS + 1] = {};
};

bool Host::fail(char const* why) {
    Text<120> t;
    t.add("xhci: ").add(why);
    Sys::log(t.cstr());
    return false;
}

Device& Host::deviceForSlot(u8 slot) {
    for (auto& device : _devices)
        if (device.present and device.slot == slot)
            return device;
    return _devices[0]; // (callers check present first)
}

bool Host::start() {
    long bar = Sys::deviceBar(DEVICE, 0);
    _registers = bar > 0 ? reinterpret_cast<u8 volatile*>(Sys::memoryMap(static_cast<Sys::Handle>(bar))) : nullptr;
    if (not _registers)
        return fail("can't map the controller's registers");

    // What the controller says it is. Every register block hangs off these.
    _operational = read32(0x00) & 0xFF; // CAPLENGTH
    if (_operational == 0 or _operational > 0x40)
        return fail("implausible capability register length");
    u32 params = read32(HCSPARAMS1);
    _slots = params & 0xFF;
    _ports = params >> 24;
    if (_ports > MAX_PORTS)
        _ports = MAX_PORTS;
    _scratchpads = read32(HCSPARAMS2) >> 27;
    // DBOFF and RTSOFF are single 32-bit registers (reading them wide would
    // run into the next one).
    _runtime = read32(REG_RTSOFF) & ~u64{0xF};
    _doorbells = read32(REG_DBOFF) & ~u64{3};
    if (not _runtime or not _doorbells)
        return fail("the controller reports no runtime registers or doorbells");
    if (not(read32(_operational + OP_PAGESIZE) & 1))
        return fail("the controller doesn't support 4 KiB pages");

    // The driver's memory the controller reads and writes. A controller
    // without 64-bit addressing gets it below 4 GiB.
    bool wide = read32(HCCPARAMS1) & 1;
    long memory = Sys::memoryCreate(POOL_PAGES * PAGE, wide ? 0 : Sys::MEMORY_BELOW_4G);
    _memory = memory > 0 ? static_cast<u8*>(Sys::memoryMap(static_cast<Sys::Handle>(memory))) : nullptr;
    long physical = memory > 0 ? Sys::dmaAddress(DEVICE, static_cast<Sys::Handle>(memory)) : -1;
    if (not _memory or physical < 0)
        return fail("can't get DMA memory for the rings and contexts");
    _physical = static_cast<u64>(physical);

    // Reset, and wait for the controller to come back (halted, ready).
    unsigned long start = Sys::timeMs();
    while (read32(_operational + OP_USBSTS) & USBSTS_NOT_READY) {
        if (Sys::timeMs() - start > 500)
            return fail("the controller never became ready");
        Sys::yield();
    }
    write32(_operational + OP_USBCMD, USBCMD_RESET);
    start = Sys::timeMs();
    for (;;) {
        u32 status = read32(_operational + OP_USBSTS);
        if (status & USBSTS_NOT_READY) {
            if (Sys::timeMs() - start > 500)
                return fail("the controller reset never finished");
        } else if (status & USBSTS_HALTED) {
            break; // reset done: halted and waiting for the go
        }
        Sys::yield();
    }

    // The device context base address array. Some real controllers want
    // scratchpad buffers before they run at all: entry 0 points at them.
    u64* dcbaa = reinterpret_cast<u64*>(pool(PAGE_DCBAA));
    if (_scratchpads) {
        long scratch = Sys::memoryCreate((_scratchpads + 1) * PAGE, wide ? 0 : Sys::MEMORY_BELOW_4G);
        u8* mapped = scratch > 0 ? static_cast<u8*>(Sys::memoryMap(static_cast<Sys::Handle>(scratch))) : nullptr;
        long scratchPhysical = scratch > 0 ? Sys::dmaAddress(DEVICE, static_cast<Sys::Handle>(scratch)) : -1;
        if (not mapped or scratchPhysical < 0)
            return fail("can't get the controller's scratchpad memory");
        u64* array = reinterpret_cast<u64*>(mapped);
        for (u32 i = 0; i < _scratchpads; i++)
            array[i] = static_cast<u64>(scratchPhysical) + (i + 1) * PAGE;
        dcbaa[0] = static_cast<u64>(scratchPhysical); // (the memory handles stay open)
    }
    write64(_operational + OP_DCBAAP, poolPhysical(PAGE_DCBAA));

    // The command ring.
    _command.init(reinterpret_cast<Trb volatile*>(pool(PAGE_COMMAND)), poolPhysical(PAGE_COMMAND), 256);
    write64(_operational + OP_CRCR, poolPhysical(PAGE_COMMAND) | 1); // cycle state 1

    // The event ring: one segment, through a one-entry segment table.
    _events = reinterpret_cast<Trb volatile*>(pool(PAGE_EVENTS));
    _eventsPhysical = poolPhysical(PAGE_EVENTS);
    u32* segmentTable = reinterpret_cast<u32*>(pool(PAGE_EXTRA));
    segmentTable[0] = static_cast<u32>(_eventsPhysical);
    segmentTable[1] = static_cast<u32>(_eventsPhysical >> 32);
    segmentTable[2] = EVENT_RING;
    segmentTable[3] = 0;
    write32(_runtime + RT_ERSTSZ, 1);
    write64(_runtime + RT_ERSTBA, poolPhysical(PAGE_EXTRA));
    write64(_runtime + RT_ERDP, _eventsPhysical | ERDP_HANDLER_BUSY);

    // Everything is in place: slots, interrupts, and go.
    write32(_operational + OP_CONFIG, _slots);
    write32(_runtime + RT_IMAN, IMAN_ENABLED);
    write32(_operational + OP_USBCMD, USBCMD_RUN | USBCMD_INTERRUPTS);
    start = Sys::timeMs();
    while (read32(_operational + OP_USBSTS) & USBSTS_HALTED) {
        if (Sys::timeMs() - start > 500)
            return fail("the controller won't start");
        Sys::yield();
    }

    Text<120> t;
    t.add("xhci: ready, ").add(_ports).add(" port(s), ").add(_slots).add(" slot(s)");
    if (irqHandle)
        t.add(", interrupts");
    Sys::log(t.cstr());
    return true;
}

// One command on the command ring, and its completion. `slotId` comes back
// from Enable Slot; other commands echo the slot they were for.
bool Host::command(u64 parameter, u32 control, u32& completion) {
    Trb volatile* trb = _command.produce();
    u64 trbAddress = _command.physical + static_cast<u64>(trb - _command.trbs) * sizeof(Trb);
    trb->parameter = parameter;
    trb->status = 0;
    trb->control = (_command.cycle ? TRB_CYCLE : 0) | control;
    asm volatile("" : : : "memory");
    _commandResult.trb = 0;
    commandDoorbell();
    u8 slotId = 0;
    waitCommand(trbAddress, completion, slotId);
    _lastSlotId = slotId;
    return completion == CC_SUCCESS;
}

void Host::waitCommand(u64 trbAddress, u32& completion, u8& slotId) {
    unsigned long start = Sys::timeMs();
    for (;;) {
        processEvents();
        if (_commandResult.trb == trbAddress) {
            completion = _commandResult.completion;
            slotId = _commandResult.slotId;
            return;
        }
        if (Sys::timeMs() - start > 500) {
            completion = 0;
            slotId = 0;
            fail("a controller command didn't complete in time");
            return;
        }
        Sys::yield();
    }
}

// A control transfer on ep0: a SETUP TRB, the data stage if any, and a
// STATUS TRB. Data read lands in the setup scratch page.
bool Host::control(Device& device, u8 requestType, u8 request, u16 value, u16 index, u16 length,
                   u16& transferred) {
    transferred = 0;
    u64 setup = requestType | u64{request} << 8 | u64{value} << 16 | u64{index} << 32 | u64{length} << 48;
    bool read = length != 0 and (requestType & 0x80);

    Trb volatile* trb = device.control.produce();
    trb->parameter = setup;
    trb->status = 8;
    trb->control = (device.control.cycle ? TRB_CYCLE : 0) | TRB_SETUP << 10 | TRB_IMMEDIATE;

    if (length != 0) {
        trb = device.control.produce();
        trb->parameter = poolPhysical(PAGE_SETUP);
        trb->status = length;
        trb->control = (device.control.cycle ? TRB_CYCLE : 0) | TRB_DATA << 10 | (read ? TRB_IN : 0);
    }

    trb = device.control.produce();
    trb->parameter = 0;
    trb->status = 0;
    trb->control = (device.control.cycle ? TRB_CYCLE : 0) | TRB_STATUS << 10 | (read ? 0 : TRB_IN) | TRB_IOC;
    asm volatile("" : : : "memory");
    doorbell(device.slot, 1); // ep0's DCI

    unsigned long start = Sys::timeMs();
    unsigned long at = _transferResult.sequence;
    for (;;) {
        processEvents();
        if (_transferResult.sequence != at and _transferResult.slotId == device.slot and
            _transferResult.endpoint == 1) {
            u32 completion = _transferResult.completion;
            if (completion != CC_SUCCESS and completion != CC_SHORT_PACKET)
                return false;
            u32 residual = _transferResult.residual & 0x1FFFFF;
            if (residual > length)
                residual = length;
            transferred = length - static_cast<u16>(residual);
            return true;
        }
        if (Sys::timeMs() - start > 500)
            return fail("a control transfer didn't complete in time");
        Sys::yield();
    }
}

// Reads `length` bytes of a descriptor into `out` (through the scratch page).
bool Host::readDescriptor(Device& device, u8 type, u16 length, u8* out) {
    u16 got = 0;
    if (not control(device, 0x80, REQUEST_GET_DESCRIPTOR, static_cast<u16>(type) << 8, 0, length, got) or
        got != length)
        return false;
    memcpy(out, pool(PAGE_SETUP), length);
    return true;
}

bool Host::resetPort(u32 port) {
    // Keep power on, start the reset; the change bit says when it's done.
    portWrite(port, portRead(port) | PORTSC_RESET);
    unsigned long start = Sys::timeMs();
    for (;;) {
        u32 status = portRead(port);
        if (status & PORTSC_ALL_CHANGES) {
            portWrite(port, status | PORTSC_ALL_CHANGES); // write 1 to clear
            status = portRead(port);
        }
        if (status & PORTSC_ENABLED)
            return true;
        if (Sys::timeMs() - start > 200)
            return fail("a port reset didn't finish");
        Sys::yield();
    }
}

bool Host::connect(u32 port, u32 status) {
    if (not(status & PORTSC_CONNECT))
        return true; // gone again already

    u8 speed = static_cast<u8>((status & PORTSC_SPEED) >> 10); // 1 full, 2 low, 3 high, 4 super
    if (speed == 4) {
        Sys::log("xhci: a super-speed device: not supported yet");
        return true;
    }

    Device* device = nullptr;
    u32 contextIndex = 0;
    for (u32 i = 0; i < MAX_DEVICES; i++)
        if (not _devices[i].present) {
            device = &_devices[i];
            contextIndex = i;
            break;
        }
    if (not device)
        return fail("no free device slot: too many USB devices");

    // A slot for the device.
    u32 completion = 0;
    if (not command(0, TRB_ENABLE_SLOT << 10, completion)) {
        fail("can't enable a slot for the device");
        return true;
    }
    u8 slot = _lastSlotId;
    if (slot == 0)
        return true;

    device->present = true;
    device->slot = slot;
    device->port = static_cast<u8>(port);
    device->speed = speed;
    device->kind = 0;
    device->endpoint = 0;
    device->reported = false;
    memset(device->previous, 0, sizeof(device->previous));

    // Where the controller keeps this device's contexts, and the input
    // context this driver fills in for it. A reused page must not leave the
    // last device's input context behind (its add flags would be read).
    u32 devicePage = PAGE_DEVICE + 4 * contextIndex;
    u64* dcbaa = reinterpret_cast<u64*>(pool(PAGE_DCBAA));
    dcbaa[slot] = poolPhysical(devicePage + 1);
    u8* input = pool(devicePage);
    memset(input, 0, PAGE);
    u32* inputControl = reinterpret_cast<u32*>(input);
    u32* slotContext = reinterpret_cast<u32*>(input + CTX_SLOT);
    u32* ep0 = reinterpret_cast<u32*>(input + CTX_EP(1));
    device->control.init(reinterpret_cast<Trb volatile*>(pool(devicePage + 2)),
                         poolPhysical(devicePage + 2), 16);
    device->reports.init(reinterpret_cast<Trb volatile*>(pool(devicePage + 3)),
                         poolPhysical(devicePage + 3), 16);
    device->report = pool(PAGE_EXTRA) + 16 + 8 * contextIndex;
    device->reportPhysical = poolPhysical(PAGE_EXTRA) + 16 + 8 * contextIndex;

    // Address the device, but blocked (BSR): it stays at address 0, so ep0's
    // real maximum packet size can be read before the address is set.
    u16 maxPacket0 = speed == 3 ? 64 : 8; // high speed defaults to 64, the rest to 8
    inputControl[1] = 0x3; // add the slot and ep0 contexts
    slotContext[0] = u32{speed} << 20 | 1u << 27; // speed, one context entry
    slotContext[1] = u32{port} << 16;            // the root port it hangs on
    ep0[0] = 0;
    ep0[1] = EP_CERR | EP_CONTROL | u32{maxPacket0} << 16;
    ep0[2] = static_cast<u32>(device->control.physical) | 1; // the ring, cycle state 1
    ep0[3] = static_cast<u32>(device->control.physical >> 32);
    ep0[4] = 8; // average TRB length

    if (not command(poolPhysical(devicePage),
                    TRB_ADDRESS_DEVICE << 10 | TRB_BLOCK_ADDRESS | u32{slot} << 24, completion)) {
        fail("the controller refused the device's input context");
        disconnect(*device);
        return true;
    }

    // The first 8 bytes of the device descriptor hold bMaxPacketSize0.
    u8 deviceDescriptor[18] = {};
    if (not readDescriptor(*device, DESCRIPTOR_DEVICE, 8, deviceDescriptor)) {
        disconnect(*device);
        return true;
    }
    if (deviceDescriptor[7] != maxPacket0)
        ep0[1] = EP_CERR | EP_CONTROL | u32{deviceDescriptor[7]} << 16;

    // Now the real address: the same input context, with the right size.
    if (not command(poolPhysical(devicePage), TRB_ADDRESS_DEVICE << 10 | u32{slot} << 24, completion)) {
        disconnect(*device);
        return true;
    }

    // The full descriptors: what kind of device this is.
    if (not readDescriptor(*device, DESCRIPTOR_DEVICE, 18, deviceDescriptor)) {
        disconnect(*device);
        return true;
    }
    u16 configurationLength = 0;
    {
        u8 header[9] = {};
        if (not readDescriptor(*device, DESCRIPTOR_CONFIGURATION, 9, header)) {
            disconnect(*device);
            return true;
        }
        configurationLength = static_cast<u16>(header[2] | header[3] << 8);
        if (configurationLength < 9 or configurationLength > PAGE) {
            disconnect(*device);
            return true;
        }
    }
    u8* configuration = pool(PAGE_CONFIGURATION);
    if (not readDescriptor(*device, DESCRIPTOR_CONFIGURATION, configurationLength, configuration)) {
        disconnect(*device);
        return true;
    }

    // Find a HID boot keyboard or mouse: its interface, and the interrupt IN
    // endpoint it reports through.
    u8 interfaceClass = 0, interfaceNumber = 0, interfaceProtocol = 0;
    u8 endpointAddress = 0, endpointInterval = 0;
    u16 endpointSize = 0;
    for (u32 i = 9; i + 2 <= configurationLength;) {
        u8 length = configuration[i], type = configuration[i + 1];
        if (length < 2 or i + length > configurationLength)
            break;
        if (type == 4) { // interface
            interfaceNumber = configuration[i + 2];
            interfaceClass = configuration[i + 5];
            interfaceProtocol = configuration[i + 7];
        } else if (type == 5 and interfaceClass == 3 and (interfaceProtocol == 1 or interfaceProtocol == 2)) {
            if ((configuration[i + 3] & 3) == 3 and (configuration[i + 2] & 0x80)) { // interrupt, IN
                endpointAddress = configuration[i + 2];
                endpointSize = static_cast<u16>(configuration[i + 4] | configuration[i + 5] << 8);
                endpointInterval = configuration[i + 6];
            }
        }
        i += length;
    }
    if (not endpointAddress) {
        Sys::log("xhci: a device that is no HID keyboard or mouse: ignored");
        disconnect(*device);
        return true;
    }
    device->kind = interfaceProtocol;
    device->endpoint = static_cast<u8>(endpointAddress & 0xF);
    device->maxPacket = static_cast<u8>(endpointSize);
    // The polling rate for the endpoint context. High speed wants
    // 2^(bInterval-1) 125-microsecond turns; the rest, a rate in
    // milliseconds, which this driver rounds to 2 ms.
    device->interval = speed == 3 ? (endpointInterval > 1 ? endpointInterval - 1 : 1) : 4;

    // Boot protocol, and the configuration the interface came from.
    u16 moved = 0;
    if (not control(*device, 0x21, REQUEST_SET_PROTOCOL, 0, interfaceNumber, 0, moved) or
        not control(*device, 0x00, REQUEST_SET_CONFIGURATION, configuration[5], 0, 0, moved)) {
        disconnect(*device);
        return true;
    }

    // The endpoint, in the device context the controller keeps.
    u8 dci = static_cast<u8>(2 * device->endpoint + 1); // the IN side
    memset(input, 0, PAGE); // (the device context page and rings are NOT touched)
    inputControl = reinterpret_cast<u32*>(input);
    slotContext = reinterpret_cast<u32*>(input + CTX_SLOT);
    u32* endpoint = reinterpret_cast<u32*>(input + CTX_EP(dci));
    inputControl[1] = 0x1 | 1u << dci; // add the slot context and this endpoint
    slotContext[0] = u32{speed} << 20 | u32{dci} << 27;
    slotContext[1] = u32{port} << 16;
    endpoint[0] = u32{device->interval} << 16;
    endpoint[1] = EP_CERR | EP_INTERRUPT_IN | u32{device->maxPacket} << 16;
    endpoint[2] = static_cast<u32>(device->reports.physical) | 1;
    endpoint[3] = static_cast<u32>(device->reports.physical >> 32);
    endpoint[4] = device->maxPacket;

    if (not command(poolPhysical(devicePage), TRB_CONFIGURE_ENDPOINT << 10 | u32{slot} << 24, completion)) {
        disconnect(*device);
        return true;
    }

    queueReport(*device);
    Text<120> t;
    t.add("xhci: port ").add(port).add(": ").add(device->kind == 1 ? "keyboard" : "mouse");
    t.add(speed == 3 ? ", high speed" : speed == 1 ? ", full speed" : ", low speed");
    Sys::log(t.cstr());
    return true;
}

void Host::disconnect(Device& device) {
    if (not device.present)
        return;
    u32 completion = 0;
    command(0, TRB_DISABLE_SLOT << 10 | u32{device.slot} << 24, completion);
    reinterpret_cast<u64*>(pool(PAGE_DCBAA))[device.slot] = 0;
    device.present = false;
}

// Give the device a place to write its next report.
void Host::queueReport(Device& device) {
    Trb volatile* trb = device.reports.produce();
    trb->parameter = device.reportPhysical;
    trb->status = device.maxPacket;
    trb->control = (device.reports.cycle ? TRB_CYCLE : 0) | TRB_NORMAL << 10 | TRB_IOC | TRB_SHORT_PACKET_OK;
    asm volatile("" : : : "memory");
    doorbell(device.slot, static_cast<u8>(2 * device.endpoint + 1));
}

void Host::sendKey(Device& device, u8 scancode, bool pressed) {
    InputEvent event = {};
    event.type = InputType::Key;
    event.pressed = pressed;
    event.scancode = scancode;
    event.character = scancode < KEY_TABLE_SIZE ? (device.shift ? KEY_SHIFTED[scancode] : KEY_NORMAL[scancode]) : 0;
    if (eventsChannel)
        eventsChannel->send(event);
}

void Host::handleReport(Device& device) {
    u8 const* report = device.report;

    if (not device.reported) { // one line per device, so a silent port shows up
        device.reported = true;
        Text<120> t;
        t.add("xhci: port ").add(device.port).add(": reports are coming in");
        Sys::log(t.cstr());
    }

    if (device.kind == 2) { // mouse: buttons, dx, dy, and often a wheel byte
        InputEvent event = {};
        event.type = InputType::Mouse;
        event.buttons = report[0] & 0x07;
        event.dx = static_cast<short>(static_cast<signed char>(report[1]));
        event.dy = static_cast<short>(-static_cast<signed char>(report[2]));
        if (device.maxPacket >= 4)
            event.wheel = static_cast<signed char>(-static_cast<signed char>(report[3]));
        if ((event.dx or event.dy or event.buttons or event.wheel) and eventsChannel)
            eventsChannel->send(event);
        return;
    }

    if (device.kind != 1) // keyboard: modifiers, then up to six keys
        return;

    static constexpr u8 MODIFIER_TO_SET1[8] = {0x1D, 0x2A, 0x38, 0, 0x1D, 0x36, 0x38, 0};
    u8 const modifiers = report[0];
    u8 const previousModifiers = device.previous[0];
    for (u32 bit = 0; bit < 8; bit++)
        if ((modifiers ^ previousModifiers) & (1 << bit))
            if (u8 scancode = MODIFIER_TO_SET1[bit])
                sendKey(device, scancode, (modifiers & (1 << bit)) != 0);
    device.shift = (modifiers & (1 << 1)) != 0 or (modifiers & (1 << 5)) != 0;

    // Presses first (new usages), then releases, by comparing the two
    // reports. 1..3 are the rollover alarm: drop the whole report.
    for (u32 i = 2; i < 8; i++) {
        u8 usage = report[i];
        if (usage < 4)
            continue;
        bool was = false;
        for (u32 j = 2; j < 8; j++)
            if (device.previous[j] == usage)
                was = true;
        if (not was and usage < sizeof(USAGE_TO_SET1))
            if (u8 scancode = USAGE_TO_SET1[usage])
                sendKey(device, scancode, true);
    }
    for (u32 i = 2; i < 8; i++) {
        u8 usage = device.previous[i];
        if (usage < 4)
            continue;
        bool still = false;
        for (u32 j = 2; j < 8; j++)
            if (report[j] == usage)
                still = true;
        if (not still and usage < sizeof(USAGE_TO_SET1))
            if (u8 scancode = USAGE_TO_SET1[usage])
                sendKey(device, scancode, false);
    }
    memcpy(device.previous, report, 8);
}

// Read whatever the controller has put on the event ring. Transfer events
// for input devices are handled here; commands and ep0 transfers are noted
// for whoever waits on them; ports are flagged for poll().
void Host::processEvents() {
    bool any = false;
    for (;;) {
        Trb volatile& trb = _events[_eventIndex];
        if ((trb.control & TRB_CYCLE) != (_eventCycle ? 1u : 0u))
            break; // no more events
        any = true;
        u32 type = (trb.control >> 10) & 0x3F;

        if (type == EVENT_COMMAND_COMPLETE) {
            _commandResult.trb = trb.parameter;
            _commandResult.completion = completionCode(trb);
            _commandResult.slotId = static_cast<u8>(trb.control >> 24);
        } else if (type == EVENT_TRANSFER) {
            u8 slot = static_cast<u8>(trb.control >> 24);
            u8 endpoint = static_cast<u8>((trb.control >> 16) & 0x1F);
            Device& device = deviceForSlot(slot);
            if (device.present and device.slot == slot) {
                u32 completion = completionCode(trb);
                if (endpoint == 1) { // ep0: a control transfer's answer
                    _transferResult.sequence++;
                    _transferResult.completion = completion;
                    _transferResult.residual = trb.status & 0x1FFFFF;
                    _transferResult.slotId = slot;
                    _transferResult.endpoint = 1;
                } else if (completion == CC_SUCCESS or completion == CC_SHORT_PACKET) {
                    handleReport(device);
                    queueReport(device);
                } else {
                    // A stalled or failed endpoint gets another chance; a
                    // device that's gone is disconnected by its port.
                    queueReport(device);
                }
            }
        } else if (type == EVENT_PORT_CHANGE) {
            u8 port = static_cast<u8>(trb.parameter >> 24);
            if (port and port <= MAX_PORTS)
                _portChanged[port] = true;
        }

        _eventIndex++;
        if (_eventIndex == EVENT_RING) {
            _eventIndex = 0;
            _eventCycle = !_eventCycle;
        }
    }
    if (any) {
        // Tell the controller how far we've read, and that we're ready for
        // more (the pending bit clears the interrupt line).
        write64(_runtime + RT_ERDP, _eventsPhysical + _eventIndex * sizeof(Trb) | ERDP_HANDLER_BUSY);
        write32(_runtime + RT_IMAN, IMAN_ENABLED | IMAN_PENDING);
    }
}

void Host::scanPorts() {
    for (u32 port = 1; port <= _ports; port++) {
        u32 status = portRead(port);
        if (status & PORTSC_ALL_CHANGES)
            portWrite(port, status | PORTSC_ALL_CHANGES); // clear stale changes
        if (status & PORTSC_CONNECT) {
            if (resetPort(port))
                connect(port, portRead(port));
        }
    }
}

void Host::poll() {
    processEvents();
    for (u32 port = 1; port <= _ports; port++) {
        if (not _portChanged[port])
            continue;
        _portChanged[port] = false;
        u32 status = portRead(port);
        portWrite(port, status | PORTSC_ALL_CHANGES); // consume the changes
        if (not(status & PORTSC_CONNECT)) {           // unplugged
            for (auto& device : _devices)
                if (device.present and device.port == port)
                    disconnect(device);
            Text<120> t;
            t.add("xhci: port ").add(port).add(": unplugged");
            Sys::log(t.cstr());
        } else if (not(status & PORTSC_ENABLED) and resetPort(port)) {
            connect(port, portRead(port));
        }
    }
}

} // namespace

int main() {
    // Handle 2 is the controller's interrupt line when there is one, and
    // the events channel is then handle 3. (Init hands the channel over
    // last, so this just looks at whether handle 3 exists.)
    long hasIrq = Sys::rights(3);
    Sys::Handle eventsHandle = hasIrq >= 0 ? 3 : 2;
    Sys::Handle irqHandle = hasIrq >= 0 ? 2 : 0;

    Channel events(eventsHandle);
    eventsChannel = &events;

    Host host;
    host.irqHandle = irqHandle;
    if (not host.start())
        return 1;
    host.scanPorts();

    // The interrupt (when there is a usable line) arrives as a message; the
    // 20 ms timeout keeps a polled controller working too.
    Channel interrupt, interruptSender;
    Channel::createPair(interrupt, interruptSender);
    if (irqHandle) {
        if (Sys::irqBind(irqHandle, interruptSender.handle(), irqHandle) != Sys::OK)
            host.irqHandle = irqHandle = 0; // (won't happen: init checked)
    }

    for (;;) {
        Sys::Handle endpoints[1] = {interrupt.handle()};
        long ready = Sys::wait(endpoints, 1, irqHandle ? 200 : 20);
        if (ready == 0) {
            Sys::IrqMessage message;
            interrupt.recv(message, nullptr, Sys::RECV_NONBLOCK);
        }
        host.poll();
        if (irqHandle)
            Sys::irqAck(irqHandle);
    }
}

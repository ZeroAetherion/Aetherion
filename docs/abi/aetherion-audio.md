# `/dev/aetherion-audio` — Ring-3 ABI

Status: new in Aetherion v4.4.0 (ABI version 1). This
document is the whole interface: a client can be written from it alone,
without reading or linking any Aetherion crate.

`/dev/aetherion-audio` gives a Ring-3 audio service the kernel's audio
devices as **PCM streams**. A stream is a ring of PCM frames in shared
memory that is at the same time the device's DMA buffer: the controller
reads a playback ring, and writes a capture ring, through its IOMMU domain,
so the kernel copies no sample. The registers, the interrupts and every DMA
mapping stay in the kernel; the client sees memory, a few `ioctl`s and a
descriptor to wait on.

Today the devices are Intel / AMD High Definition Audio controllers (PCI
class 04:03) and the codecs behind them. USB Audio Class 2.0 devices are
not served yet.

All integers are little-endian. Structure fields are naturally aligned and
the sizes given are exact; a reserved field must be zero where the client
writes it and must be ignored where it reads it.

## 1. Authority

Access is decided by the process's `Object::Audio` capability: **kind 17**
in `PR_AETHERION_CAPS` (`aetherion-bus.md`, sections 2 and 4).

| operation                                   | rights needed   |
|---------------------------------------------|-----------------|
| open `/dev/aetherion-audio`, `INFO`, `ENDPOINT` | READ        |
| `OPEN` on a playback endpoint               | READ and WRITE  |
| `OPEN` on a capture endpoint                | READ and EXECUTE |

* A process the kernel starts with write access to the volume holds READ,
  WRITE and EXECUTE; a read-only one holds READ.
* **Capture is never inherited silently.** A forked child gets at most READ
  and WRITE unless its parent named the kind:
  `prctl(PR_AETHERION_CAPS, SET_CHILD_SCOPE, 17, READ|WRITE|EXECUTE)`.
  `SET_CHILD_SCOPE(0, mask)` (every kind at once) leaves the EXECUTE bit of
  kind 17 as it was. `RESTRICT(17, rights)` narrows the caller's own
  capability for good.
* Without an audio controller there is no capability, and opening the
  device fails with `ENODEV`. With a capability that lacks READ it fails
  with `EACCES`.
* A stream is its own capability, derived from the opener's audio
  capability. If that capability is revoked or deleted, the kernel closes
  every stream opened through it (section 7).
* Every open, refusal and close is recorded in the opening process's audit
  chain.

There is no ambient access: uid 0 means nothing here.

## 2. The device node

`/dev/aetherion-audio` is a character device, major 10, minor 246. Open it
with any access mode. It has no `read`, `write` or `mmap`; it answers three
`ioctl`s. Request numbers use Linux's encoding
(`dir << 30 | size << 16 | 'A' << 8 | nr`, with `dir` 1 = write, 2 = read).

| request    | value        | argument                              |
|------------|--------------|---------------------------------------|
| `INFO`     | `0x80204101` | `struct aetherion_audio_info *` (out) |
| `ENDPOINT` | `0xc0404102` | `struct aetherion_audio_endpoint *` (in: `index`; out: all) |
| `OPEN`     | `0x40204103` | `struct aetherion_audio_open *` (in); returns a stream descriptor |

Any other request is `ENOTTY`.

### 2.1 `INFO`

```c
struct aetherion_audio_info {   /* 32 bytes */
    uint32_t version;           /* 1 */
    uint32_t devices;           /* controllers attached */
    uint32_t endpoints;         /* endpoints over all of them */
    uint32_t streams;           /* streams open now, every process's */
    uint64_t reserved[2];
};
```

### 2.2 `ENDPOINT`

An endpoint is one place sound leaves or enters: a codec's line out, a
headphone jack, a microphone. Endpoints are numbered `0 .. endpoints - 1`;
the numbering is stable while the machine runs.

```c
struct aetherion_audio_endpoint {   /* 64 bytes */
    uint32_t index;                 /* in */
    uint32_t flags;
    uint32_t device;                /* which controller */
    uint32_t kind;
    uint32_t rates;
    uint32_t bits;
    uint32_t channels;              /* most channels in a frame */
    uint32_t vendor;                /* codec vendor << 16 | device */
    char     name[32];              /* NUL-terminated, for people */
};
```

`flags`:

| bit | name          | meaning |
|-----|---------------|---------|
| 0   | `CAPTURE`     | a capture endpoint (else playback) |
| 1   | `JACK_DETECT` | the jack reports whether something is plugged in |
| 2   | `PLUGGED`     | something is plugged in (only meaningful with bit 1) |
| 3   | `BUSY`        | a stream is open on it |

`kind`: 0 other, 1 line out, 2 speaker, 3 headphones, 4 line in,
5 microphone, 6 digital.

`rates`: bit *i* set = the *i*-th of 8000, 11025, 16000, 22050, 32000,
44100, 48000, 88200, 96000, 176400, 192000, 384000 Hz is supported.

`bits`: bit *i* set = the *i*-th of 8, 16, 20, 24, 32 bits per sample is
supported. Streams carry 16, 20, 24 or 32 (section 3).

An `index` past the last endpoint is `ENODEV`.

### 2.3 `OPEN`

```c
struct aetherion_audio_open {   /* 32 bytes */
    uint32_t endpoint;          /* its direction is the stream's */
    uint32_t rate;              /* Hz */
    uint8_t  channels;
    uint8_t  bits;              /* 16, 20, 24 or 32 */
    uint8_t  flags;             /* 0 */
    uint8_t  pad;               /* 0 */
    uint32_t period_frames;
    uint32_t periods;
    uint32_t reserved[3];       /* 0 */
};
```

On success the call returns a new **stream descriptor** (opened read-write,
`O_CLOEXEC` set). The stream is stopped and its ring is silence.

The ring holds `period_frames * periods` frames. The device completes one
**period** every `period_frames` frames, which is what wakes a waiting
client (section 6). Limits:

* `period_frames` 64 ..= 65536, and a period's size in bytes
  (`period_frames * frame_bytes`) must be a multiple of 128;
* `periods` 2 ..= 256;
* the ring at most 2 MiB (512 pages);
* `channels` 1 ..= 8.

For 48 kHz 16-bit stereo, `period_frames = 1024, periods = 4` is a ring of
85 ms with a wake-up every 21 ms.

| error    | when |
|----------|------|
| `EINVAL` | a nonzero `flags` / `pad` / `reserved`, a size or geometry outside the limits, or a rate / sample size / channel count the endpoint does not support |
| `ENODEV` | no such endpoint |
| `EACCES` | the capability lacks WRITE (playback) or EXECUTE (capture) |
| `EBUSY`  | the endpoint already has a stream, or its controller has no free stream engine |
| `EMFILE` | the process already holds 8 streams, or its descriptor table is full |
| `ENOMEM` | no memory for the ring |
| `EIO`    | the device failed |

One endpoint carries one stream at a time, whoever opened it.

## 3. Frames

PCM is linear, signed, little-endian and interleaved (channel 0 first).

| `bits` | bytes per sample | layout |
|--------|------------------|--------|
| 16     | 2                | the sample |
| 20, 24 | 4                | the sample in the most significant bits, the rest zero |
| 32     | 4                | the sample |

`frame_bytes = bytes per sample * channels`.

Frames are counted from 0 when the stream opens and the count never goes
back. **Frame `n` lives at ring index `n % ring_frames`**, that is at byte
offset `(n % ring_frames) * frame_bytes` of the ring, always.

## 4. The stream descriptor

| request       | value        | argument |
|---------------|--------------|----------|
| `STREAM_INFO` | `0x80404104` | `struct aetherion_audio_stream_info *` (out) |
| `START`       | `0x00004105` | none |
| `STOP`        | `0x00004106` | none |

```c
struct aetherion_audio_stream_info {    /* 64 bytes */
    uint64_t stream;            /* the kernel's id, for logs */
    uint32_t endpoint;
    uint32_t direction;         /* 0 playback, 1 capture */
    uint32_t rate;
    uint32_t channels;
    uint32_t bits;
    uint32_t frame_bytes;
    uint32_t period_frames;
    uint32_t ring_frames;
    uint64_t data_bytes;        /* size of the ring mapping */
    uint64_t status_bytes;      /* 4096 */
    uint64_t control_bytes;     /* 4096 */
};
```

`START` sets the device running through the ring; `STOP` halts it. Both are
idempotent (`START` on a running stream and `STOP` on a stopped one return
0). `START` on a failed stream is `EIO`; either on a stream the kernel
closed is `ENODEV` or `EACCES`.

* After `STOP` a **playback ring is all silence** again and `hw_ptr` holds
  the last position.
* A later `START` first moves `hw_ptr` **up to the next multiple of
  `ring_frames`**, so the rule of section 3 keeps holding. Write from that
  frame on.

The descriptor is shared by `dup` and `fork` like any open file. The stream
closes with its **last** descriptor (section 7).

## 5. The three mappings

Map the stream descriptor with `mmap(MAP_SHARED)` at these offsets:

| offset      | area         | size            | protection |
|-------------|--------------|-----------------|------------|
| `0`         | status page  | 4096            | `PROT_READ` only |
| `1 << 32`   | control page | 4096            | `PROT_READ \| PROT_WRITE` |
| `2 << 32`   | the PCM ring | `data_bytes`    | playback: read and write; capture: `PROT_READ` only |

`PROT_EXEC` is `EACCES`, as is `PROT_WRITE` on the status page or on a
capture ring. `MAP_PRIVATE` and any other offset are `EINVAL`. The mappings
cannot be `mprotect`ed or `mremap`ed (`EINVAL`).

Access all three as arrays of 64-bit words with atomic loads and stores.

### 5.1 Status page (the kernel writes it)

| word | name            | meaning |
|------|-----------------|---------|
| 0    | `MAGIC`         | `0x3130304d43504541` (the bytes `AEPCM001`) |
| 1    | `SEQ`           | sequence lock for words 3..=7: odd while they are being written |
| 2    | `STATE`         | 0 stopped, 1 running, 2 failed, 3 closed |
| 3    | `HW_PTR`        | frames the device has played or captured |
| 4    | `HW_NS`         | `CLOCK_MONOTONIC` nanoseconds at which `HW_PTR` was read from the device |
| 5    | `PERIODS`       | periods completed |
| 6    | `XRUNS`         | underruns (playback) or overruns (capture) |
| 7    | `ERRORS`        | device errors survived |
| 8    | `RATE`          | Hz |
| 9    | `CHANNELS`      | |
| 10   | `BITS`          | |
| 11   | `FRAME_BYTES`   | |
| 12   | `PERIOD_FRAMES` | |
| 13   | `RING_FRAMES`   | |
| 14   | `DIRECTION`     | 0 playback, 1 capture |

Words 8..=14 never change. To read words 3..=7 consistently: load `SEQ`; if
it is odd, try again; load the words; load `SEQ` again and accept only if
it is unchanged. A single word (`STATE`, `PERIODS`) may be loaded on its
own.

`HW_PTR` is updated at every period completion and at least every 20 ms
while the stream runs; between updates the device is ahead of it by
`(now - HW_NS) * RATE` frames.

### 5.2 Control page (the client writes it)

| word | name       | meaning |
|------|------------|---------|
| 0    | `APPL_PTR` | frames the client has written (playback) or read (capture) |

The kernel uses `APPL_PTR` for one thing: counting xruns. Whatever the
client stores there, nothing breaks.

### 5.3 Playback

The device plays the ring in order, wrapping. Frames it has played are
**zeroed before the new `HW_PTR` is published**, so a client that falls
behind is played silence, never an old period.

At any moment the client may write frames `n` with

```
max(APPL_PTR, HW_PTR)  <=  n  <  HW_PTR + RING_FRAMES
```

The loop of a player:

1. Fill the ring from frame 0 (at most `RING_FRAMES` frames), store the
   count in `APPL_PTR`, `START`.
2. Wait for a period (section 6), read `HW_PTR`.
3. Write the frames from `max(APPL_PTR, HW_PTR)` up to
   `HW_PTR + RING_FRAMES`, store the new count in `APPL_PTR`, go to 2.

Store whole frames: the device may read a frame at any time, so write each
frame (or each 64-bit word of frames) with one store, and do not write a
frame the device is about to reach in pieces. If the device reaches
`APPL_PTR` (`HW_PTR > APPL_PTR` at an update), `XRUNS` counts one underrun;
the device keeps running and plays the silence it finds. To end a stream
without an underrun, write a short tail of silence, advance `APPL_PTR` over
it and `STOP` while the device is inside the tail.

### 5.4 Capture

The device writes the ring in order, wrapping, and never waits. Frames
below `HW_PTR` are valid; frame `n` is still in the ring while
`n >= HW_PTR - RING_FRAMES`. Read them, then store how far in `APPL_PTR`.
If `HW_PTR - APPL_PTR` exceeds `RING_FRAMES` at an update, `XRUNS` counts
one overrun (the oldest frames were overwritten).

## 6. Waiting for periods

`read` on the stream descriptor returns **one `uint64_t`: the periods
completed since the previous `read`** (the buffer must hold 8 bytes, else
`EINVAL`). With none pending it blocks, or fails `EAGAIN` under
`O_NONBLOCK`. A signal interrupts it (`EINTR`, or restarted under
`SA_RESTART`).

`poll` / `epoll`:

| event     | when |
|-----------|------|
| `POLLIN`  | periods are pending for `read` |
| `POLLERR` | the device failed the stream (`STATE` 2) |
| `POLLHUP` | the kernel closed the stream (`STATE` 3) |

Pending periods are always reported first. After them, `read` on a failed
stream is `EIO` and on a closed one `ENODEV`.

The descriptor has no `write`.

## 7. Closing, revocation, failure

**Close.** When the last descriptor of a stream is closed (also by exit,
`execve`'s close-on-exec, or a kill), the kernel stops the device, takes
the ring out of the device's IOMMU domain, waits for that to take effect
and only then lets the memory go. The endpoint is free for the next
`OPEN`. Mappings that outlive the descriptor stay valid: they keep their
pages, `STATE` reads 3 (closed), and no device reaches them any more.

**Revocation.** If the capability the stream was opened through is revoked
or deleted, the kernel closes the stream the same way without waiting for
the client: `STATE` becomes 3, waiters wake with `POLLHUP`, `START` /
`STOP` fail. The client still has to `close` its descriptor.

**Failure.** A device error the stream cannot survive stops it: `STATE` 2,
`POLLERR`. Close it and open a new one.

## 8. Checkpoints

Streams are device state. A process that holds `/dev/aetherion-audio` or a
stream descriptor cannot be checkpointed (`snap.create` answers
`EOPNOTSUPP`); close them first and open them again afterwards. Restoring
or rewinding a process replaces its descriptors, which closes any stream
it held as section 7 describes, so no DMA buffer outlives it.

## 9. What a client can rely on

* The ring is never executable and is never mapped writable for a capture
  stream; the status page is never writable.
* The device reaches only the stream's own ring, and only while the stream
  is open. A ring is zero when it is handed out.
* One stream per endpoint; at most 8 streams per process.
* Formats and geometry never change while a stream is open.
* Closing never blocks on the client: a client that stops servicing its
  ring gets underruns, nothing else.

## 10. Example (48 kHz, 16-bit stereo playback)

```c
int dev = open("/dev/aetherion-audio", O_RDWR);
struct aetherion_audio_open req = {
    .endpoint = 0, .rate = 48000, .channels = 2, .bits = 16,
    .period_frames = 1024, .periods = 4,
};
int s = ioctl(dev, 0x40204103, &req);

struct aetherion_audio_stream_info info;
ioctl(s, 0x80404104, &info);
_Atomic uint64_t *status  = mmap(0, 4096, PROT_READ, MAP_SHARED, s, 0);
_Atomic uint64_t *control = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, s, 1ull << 32);
_Atomic uint64_t *ring    = mmap(0, info.data_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s, 2ull << 32);

uint64_t appl = fill(ring, 0, info.ring_frames);    /* two frames per word */
control[0] = appl;
ioctl(s, 0x4105);                                   /* START */
for (;;) {
    uint64_t periods;
    if (read(s, &periods, 8) != 8) break;           /* EIO, ENODEV */
    uint64_t hw = hw_ptr(status);                   /* under SEQ */
    uint64_t from = appl > hw ? appl : hw;
    appl = fill(ring, from, hw + info.ring_frames);
    control[0] = appl;
}
close(s);
```

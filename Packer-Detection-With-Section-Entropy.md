# Your Packer Rule Is Measuring the Wrong Bytes: What 15475 Clean Binaries and 146 Packed Samples Say About Section Entropy

Sooner or later every rule author writes this one:

```
import "math"

rule looks_packed {
  condition:
    math.entropy(0, filesize) > 7.0
}
```

The reasoning is sound. Packers compress their payload, compressed data has an
almost uniform byte distribution, and Shannon entropy measures exactly that. The
`math` module documents the scale: 0.0 when every byte is identical, 8.0 when
all 256 values are equally frequent, and anything above 7.0 is usually called
high.

The rule does not work, and the story of why turns out to be more interesting
than the fix.

## Step one: the whole file is the wrong unit

I packed 56 executables from `C:\Windows\System32` with UPX and measured each
file before and after.

| | n | min | median | max |
|---|---|---|---|---|
| original | 56 | 1.639 | 6.256 | 7.300 |
| packed | 50 | 3.562 | 7.895 | 7.936 |

The medians are far apart, which is why the idea feels right. The ranges overlap
by 3.7 points. There is no threshold you can put between those rows, and a YARA
condition is a threshold, not a distribution.

Six of the 56 are missing from the second row because UPX refused to pack them.
They are boot and kernel binaries like `winload.exe`, identical in size before
and after, and counting them as misses would only have confused the result.

The reason the whole file fails is visible as soon as you look inside one:

```
certutil.exe, original               certutil.exe, UPX packed

  .text    6.374                       UPX0    0.000
  fothk    0.016                       UPX1    7.938
  .rdata   4.918                       .rsrc   4.580
  .data    2.751
  .pdata   5.960
  .didat   0.753
  .rsrc    2.774
  .reloc   4.548
```

The compressed payload is right there at 7.938. It shares the file with `UPX0`,
an empty section that exists only to reserve space for unpacking, and with
resources that were never compressed. Averaging them together destroys the
signal. So measure the sections instead:

```
import "pe"
import "math"

rule high_entropy_section {
  condition:
    pe.is_pe and
    for any s in pe.sections : (
      math.entropy(s.raw_data_offset, s.raw_data_size) >= 7.2
    )
}
```

## Step two: now it fires too much

Run that over every PE file in `C:\Windows\System32` and `C:\Windows\SysWOW64`,
15475 binaries of both architectures, none of them packed. It matches **183 of
them**, 1.18%.

Which sections set it off:

| section | times above 7.2 |
|---|---|
| `.rsrc` | 62 |
| `.reloc` | 19 |
| `.rdata` | 16 |
| `.data` | 10 |
| `.text` | 6 |

Resources lead, and that makes sense. A `.rsrc` section holds PNGs, JPEGs and
compressed manifests, which are already compressed and therefore already high
entropy. The rule is not detecting packing, it is detecting compressed data, and
compressed data is everywhere.

## Step three: the fix everybody recommends

The standard advice is to require the high-entropy section to be both writable
and executable, on the reasoning that a packer unpacks code into memory and then
runs it. On my UPX corpus that advice looks unimprovable:

| | false positives in 15475 | detected of 168 packed |
|---|---|---|
| high entropy section | 183 | 168 |
| writable **and** executable | **0** | **168** |

Zero false positives, nothing lost. I nearly published that table and stopped.

## Step four: it does not survive contact with real samples

The 168 packed files in that table are files I packed myself, with one packer.
So I pulled every PE sample tagged with a packer or protector from
MalwareBazaar: 146 files, 66 of them VMProtect, 40 Themida, 26 NSIS, 3 ASPack,
3 Obsidium, 2 ConfuserEx, 2 UPX and four singletons.

| rule | false positives in 15475 | detected of 146 |
|---|---|---|
| high entropy section | 183 (1.18%) | 117 (80%) |
| \+ executable | **16 (0.10%)** | **103 (71%)** |
| \+ writable | 16 (0.10%) | 40 (27%) |
| \+ writable **and** executable | 0 (0%) | 17 (12%) |

The condition that was free on UPX costs six out of every seven detections on
real samples.

The mechanism is specific, and the two protectors that dominate the corpus
arrived at it independently:

| protector | n | high entropy | also executable | also writable | both |
|---|---|---|---|---|---|
| VMProtect | 66 | 62 | 53 | 5 | **1** |
| Themida | 40 | 37 | 37 | 25 | **8** |

Read the last two columns. Where these protectors leave high-entropy data, it
sits in a section that is executable: all 37 for Themida, 53 of 62 for
VMProtect. Hardly any of them make that same section writable as well, so a rule
demanding both from one section almost never fires. VMProtect is the more
extreme of the two, at one sample out of 66.

UPX puts the payload in a single section that is both, which is why the
heuristic looks perfect when UPX is all you test.

One Themida sample makes it concrete. Its eight sections, with entropy:

```
.text     6.466      .rsrc     7.982
.rdata    7.210      .idata    1.670
.data     7.353      .themida  0.000
.reloc    0.170      .boot     7.963
```

Four of them are above 7.2, and the rule that demands writable-and-executable
matches none of them.

## What the numbers actually recommend

Requiring **executable alone** takes the false positives from 183 down to 16 and
the detections from 117 down to 103. Requiring both as well removes those last
16 false positives, and takes the detections from 103 down to 17. That is a bad
trade for hunting, and the right trade only if a false positive costs you far
more than a miss.

```
import "pe"
import "math"

rule packed_section {
  condition:
    pe.is_pe and
    for any s in pe.sections : (
      math.entropy(s.raw_data_offset, s.raw_data_size) >= 7.2 and
      s.characteristics & pe.SECTION_MEM_EXECUTE != 0
    )
}
```

16 matches in 15475 clean Windows binaries, 103 of 146 real packed samples.

The 7.2 threshold is a choice, not a constant. Across the 11245 binaries in
`System32` alone, moving it from 6.8 to 7.5 takes the entropy-only rule from 262
matches down to 56 while barely moving detection, so it is the knob to turn if
your corpus is noisier than a clean Windows install.

## What this does not do

It detects a property of compression, not a packer, so it names nothing. It
matches legitimate software that ships packed, which is common in installers and
commercial protection. Of the 26 NSIS installers in the corpus only 7 reached
the entropy threshold at all, which is a reminder that an installer is not a
packer even when people tag it like one.

One more thing the corpus showed by accident. Asking MalwareBazaar for samples
tagged UPX returns a page of 100, and only 2 of those 100 are PE files. The rest
are ELF. Every article about packer detection, this one included, opens with UPX
on Windows, and I had to pack my own binaries to have enough of it to measure.
Whatever UPX is still busy doing, it is not mostly that.

## The part that is not about entropy

While checking whether entropy was even the right function, I measured the other
five statistical functions in the `math` module across normal, compressed,
encrypted and packed files. One result is worth passing on: to separate an
ordinary executable from a raw compressed or encrypted blob, `math.mean` is a
far cleaner discriminator than `math.entropy`, with a gap about twenty times
wider.

Nobody writes rules with `math.mean`. The module also offers
`serial_correlation`, `monte_carlo_pi`, `deviation`, `mode` and `percentage`,
and its reference page documents all twenty functions without a single rule
showing what to do with one of them. There is more in there than the one
function everybody reaches for.

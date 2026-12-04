# Tolerant Parser, Strict Tool: How Two Android Bankers Stop Static Analysis Before It Starts

I ran [Quark Engine](https://github.com/ev-flow/quark-engine) on two Android banking droppers, one of them from a family that targets Brazil, and it failed on both. One crashed in the constructor, before a backend was even chosen. The other crashed on the DEX header with one backend and on every manifest query with all of them. None of the failures came from the malicious code. They came from the container: one field in a ZIP header, a few fields in the binary manifest, and a DEX file that is twenty-four times larger than its header says.

This note explains each trick at the byte level, shows which line of Android accepts it and which line of the tool rejects it, and ends with the fixes I sent upstream, a small detector and two YARA rules.

The idea behind all of them is the same. An APK is read by two kinds of parsers, and they do not agree on what a valid file is.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/apk-fig-1-two-parsers.dark.svg">
  <img alt="One APK file is read by two parsers. Android reads only the fields it needs, so the app installs and runs. A strict analysis tool validates every field, stops at the first invalid one and produces no report." src="images/apk-fig-1-two-parsers.light.svg">
</picture>

*Android reads the fields it needs. A library written from the specification checks all of them. Every field that Android skips is a place to put a value that breaks the library.*

None of these techniques is new, and I list the earlier work [at the end](#earlier-work). What I add here is the exact bytes of two recent samples, the Android source lines that explain why they work, and the result of testing them against the tools I had.

## The samples

| | Sample A | Sample B |
|---|---|---|
| SHA-256 | `5c27990a38a703d843bb5184541a92c46d90b637fca6f4b6259202ff3a5d7dc4` | `9010e87d4dcd5ceb618f36558f9f1a1b5340b43b622ec13973b98abfac9c03ac` |
| Size | 1,602,768 bytes | 7,786,997 bytes |
| Package | `com.grand.bypassful` | `com.usaoqn.nonskivlbled` |
| Label | `Chrome` | `Statfarad` |
| SDK | min 26, target 28 | min 26, target 28 |
| VirusTotal | 34 of 72 engines (scan of 2025-08-26) | 10 of 71 engines (scan of 2026-08-12) |
| Detection names | `Trojan-Banker.AndroidOS.Bian`, `Android.BankBot.1050.origin`, `TrojanDropper.Agent.LEF` | `Trojan-Dropper.AndroidOS.BeatBanker`, `Andr/Banker-HDY`, `Android.MulDrop.10477` |
| Tricks | wrong manifest type, inflated string count, 24-byte attributes, removed attribute names, junk attribute, payload appended to a DEX file | fake encryption flag on two ZIP entries |

Sample A is the file attached to [Quark Engine issue #544](https://github.com/ev-flow/quark-engine/issues/544). Sample B came from my own collection.

What the detection names say about them:

- **Sample B is the Brazilian one.** Kaspersky published [BeatBanker](https://securelist.com/beatbanker-miner-and-banker/119121/) in March 2026: a dropper found only on victims in Brazil, spread through a fake Google Play page for an "INSS Reembolso" app, that installs a Monero miner and a banking module or the BTMOB RAT. The article describes an initial APK that "is packed and makes use of a native shared library", which is the structure of sample B. It does not mention the ZIP trick described below.
- **Sample A is not tied to Brazil by anything I found.** `Bian` is the name commonly mapped to the BianLian (Hydra) family, whose published target lists are Turkish and European banks. I keep it in this note because its manifest uses the same builder-style edits that have been documented in a Brazilian CraxsRAT variant, and because it is the sample that broke the tool in the most ways.

Both are droppers. The code that the manifest declares is not in the DEX files that a static tool can read:

- **Sample A** declares 28 components, most of them under `com.grand.snail` (an accessibility service, an SMS receiver, a SOCKS5 proxy service, a screencast service, a device admin receiver). Its `classes.dex` holds 19 classes of a loader. The real application class is hidden in a `meta-data` entry, covered below.
- **Sample B** declares six components under `com.usaoqn.nonskivlbled`. Its `classes.dex` is 976 bytes and has three classes. The rest is a 6.7 MB asset with an entropy of 8.0 bits per byte and a native library.

The whole Java side of sample B fits on a screen:

```smali
.class LMyriadfovl1d/Discourages;
.super Landroid/app/Application;

.method static constructor <clinit>()V
    const-string v0, "overlicentiousness"
    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
    return-void
.end method

.method public onCreate()V
    invoke-static {}, LMyriadfovl1d/Q9YQ;->gB3b()V    # public static native
    return-void
.end method
```

So the packer already hides the behaviour. The container tricks are a second layer with a different target: they do not hide the code from an analyst, they stop the automated pipeline that would have told the analyst "this is a packed dropper with these permissions and these components".

```mermaid
flowchart LR
    Z[ZIP container] --> M[AndroidManifest.xml]
    M --> D[DEX header]
    D --> C[Bytecode]
    Z -. "B: encryption flag" .-> X1["zipfile, unzip:<br/>password required"]
    M -. "A: type, names, sizes" .-> X2["AXML readers:<br/>error or nameless attributes"]
    D -. "A: appended payload" .-> X3["androguard:<br/>wrong checksum"]
    C -. "A and B: packer" .-> X4["only the loader<br/>is visible"]
```

## Trick 1: an encryption flag on data that is not encrypted

Every entry of a ZIP file has a 16-bit *general purpose bit flag*, once in the local file header and once in the central directory. Bit 0 means "this entry is encrypted". In sample B it is set on `AndroidManifest.xml` and `resources.arsc`, and on nothing else:

```
Local file header at 0x268
00000268  50 4b 03 04 14 00 01 00  00 00 54 91 f7 5c c4 69  |PK........T..\.i|
00000278  98 df bc 16 00 00 bc 16  00 00 13 00 03 00 41 6e  |..............An|
00000288  64 72 6f 69 64 4d 61 6e  69 66 65 73 74 2e 78 6d  |droidManifest.xm|
00000298  6c 00 00 00 03 00 08 00  bc 16 00 00 01 00 1c 00  |l...............|
                      ^^^^^^^^^^^
                      payload: a plain binary XML header
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/apk-fig-2-zip-encryption-flag.dark.svg">
  <img alt="The local file header of AndroidManifest.xml in sample B. The general purpose flag field holds 0x0001, the encryption bit. The compression method is stored and the compressed and uncompressed sizes are both 5,820 bytes, so there is no room for an encryption header. The payload starts with a valid binary XML header in plain text." src="images/apk-fig-2-zip-encryption-flag.light.svg">
</picture>

*The flag says "encrypted". Everything else in the header says it is not.*

Two things prove the flag is a lie without reading the payload:

- The method is 0 (stored) and the compressed size equals the uncompressed size, 5,820 bytes. Traditional ZIP encryption puts a 12-byte header in front of the data, so an encrypted stored entry is always 12 bytes larger than its content.
- The payload starts with `03 00 08 00`, the header of a binary XML file.

### Why Android accepts it

Android does not open APKs with `java.util.zip` at install time. It uses the native `libziparchive`, and that library tests exactly one bit of the flag field: bit 3, the data descriptor. The word "encrypt" does not occur in [`zip_archive.cc`](https://android.googlesource.com/platform/system/libziparchive/+/refs/heads/main/zip_archive.cc). The entry is read as what its method says: stored bytes.

This has a history. The Java `ZipFile` of older Android releases rejected the flag with `ZipException("Invalid General Purpose Bit Flag")` ([libcore, Android 6.0.1](https://android.googlesource.com/platform/libcore/+/android-6.0.1_r21/luni/src/main/java/java/util/zip/ZipFile.java)), and in 2018 the Apktool maintainer wrote that the trick no longer worked on Android. Campaigns from 2025 and this sample still use it, and the native library that reads APKs today does not check the bit. I did not find the release in which installs started to tolerate it again, and I did not install the sample on a device.

### Why tools reject it

A general ZIP library has no reason to doubt the flag:

```
>>> zipfile.ZipFile("sample-b.apk").read("AndroidManifest.xml")
RuntimeError: File 'AndroidManifest.xml' is encrypted, password required for extraction
```

```
$ unzip -t sample-b.apk
AndroidManifest.xml:  ucsize 5820 <> csize 5808 for STORED entry
   skipping: AndroidManifest.xml     unable to get password
```

Info-ZIP even subtracts the 12-byte encryption header that does not exist and then complains that the sizes disagree.

Quark Engine extracts the manifest with `zipfile` in the base class of every backend, so it died in its constructor:

```
File "quark/core/interface/baseapkinfo.py", line 92, in __extractAndroidManifest
    apk.extract(ANDROID_MANIFEST_FILE_NAME, path=tmp_dir)
RuntimeError: File <ZipInfo filename='AndroidManifest.xml' ...> is encrypted, password required for extraction
```

## Trick 2: a manifest that only Android can read

`AndroidManifest.xml` inside an APK is a binary format: a file header, a string pool, a resource map, and then one chunk per XML event. Sample A changes five things in it. Each one is harmless to Android and each one breaks a different assumption in a reader.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/apk-fig-3-manifest.dark.svg">
  <img alt="The binary manifest of sample A. The file header has type 0x0000 instead of 0x0003. The string pool declares 508 strings but has 160. The attribute that carries the permission name has no namespace and its name is an empty string, so the name is only recoverable through the resource map, where index 31 holds the resource ID of android:name. A second attribute named tag is appended to every element and points to a string outside the pool." src="images/apk-fig-3-manifest.light.svg">
</picture>

*Left: the chunks of the file and the fields that were changed. Right: how one attribute keeps its meaning for Android after its name is removed.*

```
00000000  00 00 08 00 58 57 00 00  01 00 1c 00 d8 14 00 00
          ^^^^^ type = 0x0000      ^^^^^ string pool chunk
00000010  fc 01 00 00 00 00 00 00  00 01 00 00 9c 02 00 00
          ^^^^^^^^^^^ stringCount = 508        ^^^^^^^^^^^ stringsStart = 668
```

### 2.1 The root chunk type is 0x0000

Every chunk starts with `type`, `headerSize`, `size`. The type of the root chunk must be `RES_XML_TYPE`, 0x0003. Sample A writes 0x0000.

Up to Android 14, `ResXMLTree::setTo` never looks at it. The only test on the root header is about sizes ([`ResourceTypes.cpp`, android-14.0.0_r1](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/libs/androidfw/ResourceTypes.cpp)):

```cpp
if (dtohs(mHeader->header.headerSize) > mSize || mSize > size) {
    ALOGW("Bad XML block: header size %d or total size %d is larger than data size %d\n", ...);
```

Android 15 added the check ([android-15.0.0_r1](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-15.0.0_r1/libs/androidfw/ResourceTypes.cpp)):

```cpp
if (dtohs(mHeader->header.type) != RES_XML_TYPE) {
    ALOGW("Bad XML block: expected root block type %d, got %d\n", ...);
```

So this particular trick has an expiry date: by the source, a manifest like this one should fail to parse on Android 15 and later. I read the code; I did not install the sample on a device to confirm it.

A reader that starts with `if type != 0x0003: raise` never gets further than the first two bytes. androguard knows about it: its `AXMLParser` documents that the type is sometimes changed, "probably in order to fool parsers", and continues with a warning.

### 2.2 The string pool declares 508 strings and has 160

The string pool header says `stringCount = 508`. The offset table starts after the 28-byte header and the string data starts at `stringsStart = 668`, so there is room for (668 - 28) / 4 = **160** offsets. The other 348 "offsets" are the string data itself, read as integers.

`ResStringPool::setTo` only checks that the offset table fits in the chunk:

```cpp
(mHeader->header.headerSize + (mHeader->stringCount * sizeof(uint32_t))) > size
```

28 + 508 × 4 = 2,060 bytes, and the chunk is 5,336 bytes long, so the pool is accepted. Android never asks for string 160 or above, because nothing in the file refers to one, except the junk attribute in 2.5.

A reader that allocates and decodes all `stringCount` strings up front walks into garbage offsets.

### 2.3 Attributes are 24 bytes long

Each start-element chunk carries `attributeStart`, `attributeSize` and `attributeCount`. The attribute structure is 20 bytes, and every tool I know of used to hard-code that. Sample A writes `attributeSize = 24` on all 125 elements and pads each attribute with four zero bytes:

```
00001714  02 01 10 00 70 00 00 00  0b 00 00 00 ff ff ff ff   start element, size 112
00001724  ff ff ff ff 29 00 00 00  14 00 18 00 02 00 00 00   ns=-1 name=41 start=20 size=24 count=2
00001734  00 00 00 00 ff ff ff ff  1f 00 00 00 2a 00 00 00   attr 1: ns=-1 name=31 raw=42
00001744  08 00 00 03 2a 00 00 00  00 00 00 00 25 00 00 00   type=string data=42 | pad | attr 2: ns=37
00001754  9f 00 00 00 f6 1b 00 00  08 00 00 03 f6 1b 00 00   name=159 raw=7158 type=string data=7158
00001764  00 00 00 00 ...                                    pad
```

Android honours the field. The attribute pointer is computed as `tag + attributeStart + attributeSize * idx`, and the only validation is that `attributeStart + attributeSize * attributeCount` stays inside the chunk.

A reader that steps by 20 reads the second attribute four bytes early and gets a namespace of 0, a name of 37 and a value type taken from the middle of an integer.

### 2.4 The attribute names are gone

This is the cleverest one. Look at the first attribute above: namespace -1, name index 31, value string 42, which is "android.permission.ACCESS_NETWORK_STATE". String 31 is the empty string. The attribute that should be `android:name` has no namespace and no name.

It still works because of the resource map. That chunk is an array of resource IDs, parallel to the first strings of the pool: entry *i* is the resource ID of the attribute whose name is string *i*. Entry 31 is `0x01010003`, the ID of `android:name`. When the framework resolves attributes, it asks for the ID, not the string ([`AttributeResolution.cpp`](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/libs/androidfw/AttributeResolution.cpp)):

```cpp
uint32_t cur_xml_attr = xml_parser->getAttributeNameResID(ix);
```

In sample A, 90 attributes have an empty name and only a resource ID. The resource map shows which names were blanked:

| Index | Resource ID | String in the pool | Real name |
|---|---|---|---|
| 0 | `0x0101021b` | `versionCode` | `versionCode` |
| 1 | `0x0101021c` | *(empty)* | `versionName` |
| 4 | `0x0101020c` | *(empty)* | `minSdkVersion` |
| 6 | `0x01010003` | `name` | `name` |
| 17 | `0x01010010` | *(empty)* | `exported` |
| 21 | `0x01010006` | *(empty)* | `permission` |
| 28 | `0x01010018` | *(empty)* | `authorities` |
| 31 | `0x01010003` | *(empty)* | `name` |

`name` appears twice, at 6 and at 31. The copy with the readable string is used by `<action>`, `<category>`, `<meta-data>` and `<receiver>`. The blank copy is used by all 29 `<uses-permission>` elements and by `<application>`, `<activity>`, `<activity-alias>`, `<service>` and `<provider>`: most of what an analyst wants to list. `package` and `versionCode` keep their names, which is consistent with the one place where Android does read by name: `ApkLiteParseUtils` calls `parser.getAttributeValue(null, "package")` and `getAttributeIntValue(ANDROID_RES_NAMESPACE, "versionCode", 0)`.

A tool that builds an XML tree from the strings gets something like this:

```xml
<activity ="com.grand.snail.MainActivity" ="true" android:tag="...">
```

and every query of the form `element.get("{http://schemas.android.com/apk/res/android}name")` returns nothing. No error is raised. The report is simply empty, which is worse.

### 2.5 A junk attribute on every element

The second attribute in the dump is `android:tag`, with a string value whose index is 7158. The pool has 160 strings. All 125 elements carry one, with indexes between 350 and 16,028, 124 of them distinct.

`tag` is string 159 and the resource map has 32 entries, so the attribute has no resource ID and cannot match anything the framework looks up by ID. I assume the value is never fetched; I did not trace that path. A reader that resolves every string value eagerly indexes outside its table.

### One more thing in the manifest

Not a parser trick, but it broke the tool too. The packer needs the name of the real `Application` class at run time, and stores it in the manifest:

```xml
<meta-data android:name="dexpro.Application"  android:value="恐恜恞思恔恁恒恝恗思恀恝恒恚恟思恲恃恃"/>
<meta-data android:name="dexproi.Application" android:value="com.grand.snail.App"/>
```

The first value is the second one with every UTF-16 code unit XORed with 0x6033:

```python
>>> "".join(chr(ord(c) ^ 0x6033) for c in "恐恜恞思恔恁恒恝恗思恀恝恒恚恟思恲恃恃")
'com.grand.snail.App'
```

Quark's own manifest reader decoded UTF-8 pools one signed byte at a time and called `chr()` on each. The first byte of `恐` is 0xE6, which is -26 as a signed char:

```
ValueError: chr() arg not in range(0x110000)
```

That is an ordinary bug, not something the malware aimed at. But any manifest with a non-ASCII label would have triggered it, and it shows how little real-world input the strict side of the gap sees.

## Trick 3: a DEX file with a megabyte after its end

`classes2.dex` in sample A starts like any other:

```
00000000  64 65 78 0a 30 33 35 00  85 dd ee 78 62 e6 2c 58   magic "dex\n035\0" | checksum 0x78eedd85
00000010  ea 08 dd 3c 7b d5 0b 35  36 16 5a b2 d3 15 57 e5   SHA-1 signature
00000020  4c a8 00 00 70 00 00 00  78 56 34 12 00 00 00 00   file_size = 0xa84c = 43,084
```

The header says the file is 43,084 bytes long. The ZIP entry is 1,029,964 bytes long.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/apk-fig-4-dex-tail.dark.svg">
  <img alt="classes2.dex of sample A, drawn to scale. The DEX header declares 43,084 bytes, about 4 percent of the file. The remaining 986,880 bytes are an appended payload with an entropy of 8.0 bits per byte. The Adler-32 checksum in the header is valid for the declared range, but a tool that checksums the whole file gets a mismatch. No field of the DEX format refers to the appended range." src="images/apk-fig-4-dex-tail.light.svg">
</picture>

*The valid DEX file is the thin green slice on the left. The checksum in the header covers that slice and nothing else.*

The first 43,084 bytes are a complete, valid DEX file: the Adler-32 checksum and the SHA-1 signature in the header both match that range. The other 986,880 bytes have an entropy of 8.0 bits per byte and no structure I could find.

androguard computes the checksum over the whole buffer it was given and compares it with the header:

```python
if zlib.adler32(read_at(buff, self.offset + 12)) != self.checksum:
    raise ValueError("Wrong Adler32 checksum for DEX file!")
```

This is the traceback in the issue, which dates from when androguard was Quark's default backend. The current default, dextrace, reads the file; `--core-library androguard` still fails. The file-size mismatch that would explain it is only a warning two lines later, which is never reached.

Quark had a repair path for bad checksums, behind `--auto-fix-checksum`. It did not help, because it had its own bug: it computed the Adler-32 first and wrote the new SHA-1 afterwards. The checksum covers the signature field, so the value was stale as soon as the signature changed.

### What ART does with it

The Android runtime, as far as I could read:

- On Android 13 and 14 the DEX verifier rejects any size mismatch: `if (size_ != expected_size)` gives "Bad file size" ([`dex_file_verifier.cc`, android-14.0.0_r1](https://android.googlesource.com/platform/art/+/refs/tags/android-14.0.0_r1/libdexfile/dex/dex_file_verifier.cc)).
- On Android 15 and later it only rejects a header that claims more than the mapping holds: `if (file_size > size)`. A larger file passes this check.
- The checksum is computed over the header's `file_size`, not over the mapping.

So on Android 13 and 14 the runtime should refuse to load `classes2.dex` as a DEX file at all. The app does not need it to load: the `Application` class named in the manifest, `bn.anik555.encryption.apk`, lives in `classes.dex`, which is a normal file. That makes `classes2.dex` look like a container that the loader opens by itself rather than code the runtime executes. I did not confirm which component reads the tail. The candidates are the four `libdexload_*.so` libraries in `assets/` and the `DexCrypto` class, whose strings are all encrypted. Unpacking is outside the scope of this note.

The loader itself is recognisable. The class `com.storm.fengyue.Native` and the `libdexload` library names match the stub of [Bangcle](https://github.com/KuNgia09/Bangcle), an open-source protector (not the commercial product of the same name) whose README says it loads "the encrypted dex file from memory dynamically". I did not find the `dexpro.Application` key in that project, so sample A uses either a fork or a different packer built on the same stub.

## What each reader does

Tested by me, on Windows with Python 3.12:

| Reader | Sample A | Sample B |
|---|---|---|
| Android (by the source, not tested on a device) | Root type is not checked up to Android 14 and is checked from Android 15. String count, attribute size and nameless attributes are accepted. | The flag is not checked by `libziparchive`. |
| Python `zipfile` | Reads every entry | `RuntimeError: ... is encrypted, password required` |
| Info-ZIP `unzip` | Reads every entry | `unable to get password` |
| androguard 4.1.4, manifest | Parsed: package, 28 permissions, main activity | Parsed: it has its own ZIP reader, which ignores the flag |
| androguard 4.1.4, `AnalyzeAPK` | `ValueError: Wrong Adler32 checksum for DEX file!` | Works |
| Quark Engine 26.12.1, default backend (dextrace) | Summary report and permission list work. `application`, `activities`, `receivers` and `providers` raise `ValueError` from `chr()` | Crash in the constructor |
| Quark Engine 26.12.1, `--core-library androguard` | `ValueError: Wrong Adler32 checksum`, also with `--auto-fix-checksum` | Crash in the constructor |

I did not test apktool, jadx or aapt2. Their issue trackers show the same history: [Apktool #550](https://github.com/iBotPeaches/Apktool/issues/550) for the encryption flag in 2013, [jadx #1208](https://github.com/skylot/jadx/issues/1208) for attribute names that only the resource map can recover.

Current androguard handles the manifest of sample A. The same manifest made androguard 3.x print "AXML file has an unusual resource type! Malware likes to to such stuff to anti androguard!". The tools catch up, one trick at a time, and the tricks stay in the builders for years after that because they still work against everything else.

## Fixing the tool

I sent two pull requests to Quark Engine. The rule I followed is the one the figures suggest: **read the file the way Android reads it**, and change nothing on disk.

### The encryption flag ([#1000](https://github.com/ev-flow/quark-engine/pull/1000))

Quark already had an `ApkPatcher` that edits a copy-on-write memory map of the APK before `zipfile` sees it. Clearing bit 0 in both headers of every entry is enough:

```python
ENCRYPTION_FLAG = 0x0001

for current_offset, _ in ApkPatcher._iter_cdh(raw_data, cdh_count, cdh_start_offset):
    cdh_flag_offset = current_offset + 8
    (cdh_flag,) = struct.unpack_from("<H", raw_data, cdh_flag_offset)
    if cdh_flag & ENCRYPTION_FLAG:
        struct.pack_into("<H", raw_data, cdh_flag_offset, cdh_flag & ~ENCRYPTION_FLAG)

    (lfh_offset,) = struct.unpack_from("<I", raw_data, current_offset + 42)
    lfh_flag_offset = lfh_offset + 6
    (lfh_flag,) = struct.unpack_from("<H", raw_data, lfh_flag_offset)
    if lfh_flag & ENCRYPTION_FLAG:
        struct.pack_into("<H", raw_data, lfh_flag_offset, lfh_flag & ~ENCRYPTION_FLAG)
```

A really encrypted entry would now be read as garbage instead of raising an error. That is the right trade for an APK: Android would read the same garbage.

### The manifest and the DEX tail ([#999](https://github.com/ev-flow/quark-engine/pull/999))

**Attribute names.** When the string is empty, take the name from the resource map, and assume the `android` namespace if it was removed too:

```python
attr_name = self.get_string(raw_attribute.name)

if not attr_name:
    resource_name = self._get_attribute_name_from_resource_map(raw_attribute.name)
    if resource_name:
        attr_name = resource_name
        attr_namespace = attr_namespace or ANDROID_NAMESPACE
```

```python
def _get_attribute_name_from_resource_map(self, index):
    if index < 0 or index >= len(self._resourceIds):
        return None
    return ANDROID_ATTRIBUTE_NAMES.get(self._resourceIds[index])
```

`ANDROID_ATTRIBUTE_NAMES` maps 66 resource IDs to names (`0x01010003: "name"`, `0x01010010: "exported"`, and so on). The IDs are frozen in the platform's `public.xml`, so a static table is safe.

**Strings.** Decode the whole byte string once, with `errors="replace"`, and read the length prefix properly: one or two bytes per length in UTF-8, two or four in UTF-16.

**The DEX tail.** Keep the bytes the header declares, but only if the header's own checksum proves that range is intact:

```python
@staticmethod
def _strip_dex_trailing_data(dex):
    if len(dex) < DEX_HEADER_SIZE or dex[:4] != b"dex\n":
        return dex

    (checksum,) = struct.unpack_from("<I", dex, 0x08)
    (file_size,) = struct.unpack_from("<I", dex, 0x20)

    if not DEX_HEADER_SIZE <= file_size < len(dex):
        return dex

    if zlib.adler32(dex[0x0C:file_size]) != checksum:
        return dex

    print_warning(f"Ignored {len(dex) - file_size} bytes of data appended to a DEX file.")
    return bytes(dex[:file_size])
```

The warning matters. An analyst wants to know that a megabyte of high-entropy data was skipped; that line is the finding.

After both changes:

```python
>>> from quark.core.apkinfo import AndroguardImp
>>> apk = AndroguardImp("sample-a.apk")
[!] WARNING: Ignored 986880 bytes of data appended to a DEX file.
>>> name = "{http://schemas.android.com/apk/res/android}name"
>>> [activity.get(name) for activity in apk.activities][:3]
['com.grand.snail.MainActivity', 'com.grand.snail.MainActivity2', 'com.grand.snail.WebViewActivity']
>>> apk.application.get(name)
'bn.anik555.encryption.apk'
```

The tests for both pull requests build the malformed structures from scratch, a ZIP with the flag set and a small binary XML with a blank attribute name, so the repository needs no malware sample to keep the fixes honest.

## Detecting the tricks

The fields that break tools are also cheap, stable indicators. A legitimate build never sets the encryption bit on a plain manifest and never writes a root type of zero.

[`samples/apk-anti-analysis-check.py`](samples/apk-anti-analysis-check.py) is a standalone script, standard library only, that parses the three formats by hand and reports every mismatch described above:

```
$ python apk-anti-analysis-check.py sample-a.apk
AXML header type is 0x0000, not 0x0003
AXML string pool declares 508 strings, has room for 160
AXML 90 attributes have an empty name and only a resource ID
AXML 125 string attributes point outside the pool
AXML 125 of 125 elements use an attribute size other than 20
DEX  classes2.dex: header declares 43084 bytes, file has 1029964 (986880 appended); checksum is valid for the declared size

$ python apk-anti-analysis-check.py sample-b.apk
ZIP  resources.arsc: encryption flag set on plain stored data
ZIP  AndroidManifest.xml: encryption flag set on plain stored data
```

The core of the ZIP check is the argument from Trick 1:

```python
if flags & 0x0001:
    # ZipCrypto adds a 12-byte header, so a stored entry with equal
    # sizes cannot really be encrypted.
    fake = method == 0 and csize == usize
```

For triage at scale, [`samples/apk-anti-analysis.yar`](samples/apk-anti-analysis.yar) has two rules that work on the raw APK, with no unpacking, as long as the manifest is stored:

```yara
rule apk_manifest_fake_encryption
{
    strings:
        $lfh = { 50 4B 03 04 [22] 13 00 ?? ?? 41 6E 64 72 6F 69 64 4D 61 6E 69 66 65 73 74 2E 78 6D 6C }
    condition:
        uint32(0) == 0x04034b50 and
        for any i in (1..#lfh) : (
            uint16(@lfh[i] + 6) & 1 == 1 and                         // encryption bit
            uint16(@lfh[i] + 8) == 0 and                             // stored
            uint32(@lfh[i] + 18) == uint32(@lfh[i] + 22) and         // sizes are equal
            uint16(@lfh[i] + 49 + uint16(@lfh[i] + 28) + 2) == 8     // payload is plain AXML
        )
}

rule apk_manifest_wrong_root_type
{
    strings:
        $lfh = { 50 4B 03 04 [22] 13 00 ?? ?? 41 6E 64 72 6F 69 64 4D 61 6E 69 66 65 73 74 2E 78 6D 6C }
    condition:
        uint32(0) == 0x04034b50 and
        for any i in (1..#lfh) : (
            uint16(@lfh[i] + 8) == 0 and
            uint16(@lfh[i] + 49 + uint16(@lfh[i] + 28)) != 3 and     // root type
            uint16(@lfh[i] + 49 + uint16(@lfh[i] + 28) + 2) == 8 and // root header size
            uint16(@lfh[i] + 49 + uint16(@lfh[i] + 28) + 8) == 1     // string pool follows
        )
}
```

The first rule matches sample B and the second matches sample A. Both rules need the manifest to be stored. A sample that also uses an invalid compression method, which is a separate trick that I do not cover here, needs the script instead.

## MITRE ATT&CK for Mobile

| Technique | Where |
|---|---|
| [T1406.002](https://attack.mitre.org/techniques/T1406/002/) Obfuscated Files or Information: Software Packing | Payload appended to `classes2.dex` (A); encrypted asset loaded by a native library (B) |
| [T1406](https://attack.mitre.org/techniques/T1406/) Obfuscated Files or Information | Malformed manifest (A), fake encryption flag (B), XOR-encoded class name in `meta-data` (A) |
| [T1655.001](https://attack.mitre.org/techniques/T1655/001/) Masquerading: Match Legitimate Name or Location | Application label `Chrome` (A) |

ATT&CK for Mobile (v20.1) has no technique for a container that is malformed on purpose. The T1406 page does not mention malformed manifests, ZIP header tampering or evasion of static tools; its closest procedure examples are about obfuscated content, not broken structure. T1406 is the nearest fit, and the detail has to go in the text.

## Earlier work

These techniques have been published before, some of them more than ten years ago:

- **Encryption flag.** [Apktool #550](https://github.com/iBotPeaches/Apktool/issues/550) (2013), with a sample credited to Bluebox. Zimperium found it again in [Konfety](https://zimperium.com/blog/konfety-returns-classic-mobile-threat-with-new-evasion-techniques) in 2025, next to a fake BZIP method.
- **Malformed manifests and ZIP headers.** Zimperium counted [more than 3,000 samples](https://www.zimperium.com/blog/over-3000-android-malware-samples-using-multiple-techniques-to-bypass-detection/) in 2023 and described a string count of 954 against 164 offsets. Kaspersky documented [SoumniBot](https://securelist.com/soumnibot-android-banker-obfuscates-app-manifest/112334/) in 2024. Unit 42 named the header tampering [BadPack](https://unit42.paloaltonetworks.com/apk-badpack-malware-tampered-headers/) and listed BianLian among the families, which matches the detection name of sample A. Hatching reported [SpyNote samples](https://hatching.io/blog/triage-insights-ep2/) with a wrong magic, a wrong string count and an attribute size of 24: the same combination as sample A.
- **Payload at the end of a DEX file.** cryptax described it in [KangaPack](https://cryptax.medium.com/inside-kangapack-the-kangaroo-packer-with-native-decryption-3e7e054679c4) in 2023. Unlike sample A, that packer rewrites the size, signature and checksum so the header covers the payload.
- **Brazil.** The public analysis I found that ties the manifest tricks to a Brazilian campaign is zyg0te's write-up of a [CraxsRAT variant](https://zyg0te.medium.com/investigating-some-hardening-techniques-from-a-craxsrat-brazilian-variant-879f0013ed01), whose builder offers "Confusing AndroidManifest" and "Protecting Resource Table" as options. Kaspersky's [BeatBanker](https://securelist.com/beatbanker-miner-and-banker/119121/) article covers the packer and the native loader of that family but not the encryption flag, so sample B adds one item to what is published about it. I found no report that links these container tricks to other Brazilian families.

That last point is the practical one. These are builder options. Whoever generates the APK ticks a box, and the person who operates the campaign may not know what the box does. That is why the same five manifest edits show up in unrelated families, and why a tool fix made for one sample pays off against the next.

## Notes on the method

- **The crash is the finding.** Each traceback pointed at one field. I did not have to look for the tricks; the tool listed them for me, one per run.
- **Read the platform, not the specification.** The question was never "is this file valid?". It was "which line of Android reads this field, and what does it check?". The answer changes between releases, twice in this note.
- **Fix the reader, do not repair the file.** Clearing a flag in memory or reading 43,084 bytes instead of a megabyte keeps the sample and its hashes intact. Rewriting headers on disk produces a file that no longer matches any indicator.
- **Build the test, do not store the sample.** A malformed ZIP is twenty lines of `struct.pack`. The regression tests reproduce every trick without a single byte of the malware.
- **Report what was skipped.** A megabyte of entropy after a DEX file is the most interesting thing in sample A. A tool that silently drops it has hidden the payload a second time.

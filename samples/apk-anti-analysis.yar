// Local file header of AndroidManifest.xml:
//   +6 flags, +8 method, +18 compressed size, +22 size, +26 name length (19),
//   +28 extra length, +30 name, then the extra field and the payload.

rule apk_manifest_fake_encryption
{
    meta:
        description = "AndroidManifest.xml is stored in plain text but flagged as encrypted"
    strings:
        $lfh = { 50 4B 03 04 [22] 13 00 ?? ?? 41 6E 64 72 6F 69 64 4D 61 6E 69 66 65 73 74 2E 78 6D 6C }
    condition:
        uint32(0) == 0x04034b50 and
        for any i in (1..#lfh) : (
            uint16(@lfh[i] + 6) & 1 == 1 and
            uint16(@lfh[i] + 8) == 0 and
            uint32(@lfh[i] + 18) == uint32(@lfh[i] + 22) and
            // headerSize 8 of a binary XML file, right after the type field
            uint16(@lfh[i] + 49 + uint16(@lfh[i] + 28) + 2) == 8
        )
}

rule apk_manifest_wrong_root_type
{
    meta:
        description = "Stored AndroidManifest.xml whose root chunk type is not RES_XML_TYPE"
    strings:
        $lfh = { 50 4B 03 04 [22] 13 00 ?? ?? 41 6E 64 72 6F 69 64 4D 61 6E 69 66 65 73 74 2E 78 6D 6C }
    condition:
        uint32(0) == 0x04034b50 and
        for any i in (1..#lfh) : (
            uint16(@lfh[i] + 8) == 0 and
            uint16(@lfh[i] + 49 + uint16(@lfh[i] + 28)) != 3 and
            uint16(@lfh[i] + 49 + uint16(@lfh[i] + 28) + 2) == 8 and
            // the string pool chunk follows the 8-byte file header
            uint16(@lfh[i] + 49 + uint16(@lfh[i] + 28) + 8) == 1
        )
}

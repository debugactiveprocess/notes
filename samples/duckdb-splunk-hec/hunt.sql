-- 1. read the Sysmon process-creation events exported as JSON
CREATE TABLE eid1 AS FROM read_json('sysmon_eid1.json');

-- 2. PowerShell launched with an encoded command: decode the UTF-16LE Base64
CREATE TABLE findings AS
SELECT UtcTime AS ts,
       split_part(Computer, '.', 1) AS host,
       "User" AS user_name,
       parse_filename(ParentImage) AS parent,
       replace(decode(from_base64(regexp_extract(CommandLine, '-(?:e|enc|encodedcommand)\s+([A-Za-z0-9+/=]+)', 1, 'i'))), chr(0), '') AS decoded,
       CommandLine AS command_line,
       'INC-2026-011' AS investigation
FROM eid1
WHERE EventID = 1
  AND Image ILIKE '%\powershell.exe'
  AND regexp_matches(CommandLine, '\s-(e|enc|encodedcommand)\s', 'i')
  AND (decoded ILIKE '%downloadstring%' OR decoded ILIKE '%iex%' OR parent IN ('WINWORD.EXE', 'EXCEL.EXE'));

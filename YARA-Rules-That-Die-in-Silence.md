# Rules That Die in Silence: Eight Habits Taken From the Mistakes in 80,000 Public YARA Rules

A YARA rule can fail in two ways. It can fire on something it should not, and
somebody will complain within the day. Or it can stop firing, and nobody will
ever know. A false positive files its own bug report. A dead rule sits in the
repository for years, counted in the README as coverage.

I went looking for the second kind. This note is what I found and, more
usefully, the habits that would have prevented each case.

## The data

I cloned every repository in the
[awesome-yara](https://github.com/InQuest/awesome-yara) list that contains
`.yar` or `.yara` files, added the *full* package from
[YARA Forge](https://yarahq.github.io/), and compiled every rule with
YARA-X 1.25.0, collecting errors and warnings per rule.

| | |
|---|---|
| repositories with rules | 110 |
| rule definitions | 273,763 |
| after removing two outliers | 126,039 |
| distinct rules among those | 80,550 |
| distinct rules that compile | 75,094 (93.2%) |

Two repositories were set aside because they would have drowned everything
else: one holds 126,155 machine-generated rules, the other 21,569 rules that
only compile inside a scanner that defines its own external variables.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/yara-fig-1-corpus.dark.svg">
  <img alt="Of 126,039 public YARA rule definitions, 75,094 are distinct rules that compile with YARA-X, 45,489 are copies of another rule and 5,456 are distinct rules that do not compile." src="images/yara-fig-1-corpus.light.svg">
</picture>

*More than a third of what is published is a copy of something published elsewhere.*

Two things in that table deserve a comment before the mistakes.

**More than a third of public rules are copies.** I compared rules after
dropping the `meta` section and all whitespace. Of 126,039 definitions, 45,489
are duplicates of a rule that appears elsewhere. That matters later.

**Almost nothing fails because of the language.** Of the 5,456 rules that did
not compile, 2,329 import a module that only exists in a custom build
(`androguard`, `cuckoo` and friends), 1,691 use an identifier defined by some
other tool, and 1,319 use the old `entrypoint` keyword, which YARA deprecated
in favour of `pe.entry_point` and YARA-X does not support. Syntax errors: 26.

So the rules compile. The question is whether they can match.

## 1. A constant must fit the type it is compared with

```
condition:
    ( uint32(0) == 0x4464c457f ) and filesize < 200KB and all of them
```

The ELF magic is `0x464c457f`. This constant has an extra `4`, which makes it
a 36-bit number, and `uint32` returns 32 bits. The comparison is false for
every file that exists.

That typo is in five distinct rules. Because rules get copied, it is in seven
of the repositories I cloned. In two of the five rules the check is mandatory,
so they cannot match anything. In the other three it is one side of an `or`
next to the MZ check, so the rule quietly became Windows-only.

YARA 4.5.4 compiles this without a warning. YARA-X says:

```
warning[unsatisfiable_expr]: unsatisfiable expression
   |
69 |   ( uint32( 0 ) == 0x4464c457f ) and filesize < 200KB and all of them
   |     -----------    ----------- this integer is outside the range [0,4294967295]
```

**Habit:** paste magic numbers, never retype them, and count the digits.
Eight hex digits for `uint32`, four for `uint16`.

## 2. Do not ask for more patterns than you declared

```
strings:
    $s1 = ...
    $s2 = ...
    $s3 = ...
condition:
    ( uint16(0) == 0x6d5e and filesize < 1KB and ( 8 of them ) ) or ( all of them )
```

Three patterns, `8 of them`. The first branch is dead, and the rule only
works through `all of them`, which is stricter than the author intended. I
found twelve distinct rules like this outside of test fixtures. The record is
`18 of them` in a rule with nine patterns, which has no second branch and
therefore never matches.

These usually come from generators that compute the threshold before a human
deletes some of the strings.

**Habit:** when you remove a pattern, reread the condition. Better, write
thresholds you do not have to maintain: `all of them`, `any of them`, or a
percentage such as `50% of them`.

## 3. Know the letter case of what a function returns

```
condition:
    uint32be(0) == 0x7f454c46 and elf.telfhash() == "t12db0120802d820326b9..."
```

`elf.telfhash()` returns an uppercase string, starting with `T`. I checked
with real ELF files in YARA 4.5.4 and in YARA-X, and both agree. A lowercase
literal can never be equal to it. The opposite mistake exists too:
`pe.imphash()` returns lowercase, and a rule comparing it with an uppercase
hash is equally dead.

The cause is always the same. The hash was copied from a tool or a report
that prints it in the other case.

**Habit:** normalize every hash you paste. Lowercase for `pe.imphash()` and
the `hash` module, uppercase for `elf.telfhash()`.

## 4. Guard exclusions that use a module

This one produces no warning in any engine, and it is the reason I started.

```
condition:
    ( ( uint16(0) == 0x5a4d and 1 of ($x*) ) or ( 3 of them ) )
    and not pe.imphash() == "77eaeca738dd89410a432c6bd6459907"
```

The last line excludes one known file. Now scan something that is not a PE,
which the `3 of them` branch clearly intends to support:

| expression | on a PE | on anything else |
|---|---|---|
| `pe.imphash() == "77ea..."` | false | undefined |
| `not pe.imphash() == "77ea..."` | true | undefined |
| `(...) and not ...` | true | **false** |

`not undefined` is still undefined, and `and` treats undefined as false. The
exclusion removes every script, memory dump and text file. The rule is
PE-only and nothing in it says so.

I found four rules with this problem, all in one well-known repository, one
of them tagged as a script detection. I tested each one in both engines with
an input that satisfies its strings, before and after the fix, and
[sent the fix upstream](https://github.com/Neo23x0/signature-base/pull/453).

```
and not ( uint16(0) == 0x5a4d and pe.imphash() == "77eaeca738dd89410a432c6bd6459907" )
```

On non-PE data this is `not (false and undefined)`, which is true.

**Habit:** every `not` in front of `pe.`, `elf.`, `macho.`, `dotnet.` needs a
format check inside the same parentheses, unless the rule already requires
that format.

## 5. Do not declare the same pattern twice when the condition counts

```
strings:
    $a1 = "CreateRemoteThread"
    $a2 = "CreateRemoteThread"
    $a3 = "VirtualAllocEx"
condition:
    2 of them
```

A file containing only `CreateRemoteThread` matches. One string satisfied two
patterns. I verified this in both engines.

YARA-X reported 3,176 duplicated patterns in this corpus. In the YARA Forge
package, 50 of the 93 rules with a duplicate also use a numeric `N of`. Those
rules are easier to satisfy than they look, which makes this the one mistake
in this note that creates false positives instead of silence.

**Habit:** duplicates are harmless with `all of` and `any of`, and wrong with
`N of`. Remove them either way.

## 6. Choose prefixes that cannot swallow each other

```
strings:
    $s1 = ...
    $s2 = ...
    $seq1 = { ... }
condition:
    2 of ($s*) and $seq1
```

`$s*` also matches `$seq1`. Since `$seq1` is required, it always counts
toward `2 of ($s*)`, and the rule needs one of `$s1`, `$s2` instead of two.
YARA-X flags this as `unintended_pattern_in_set`: 245 times here.

**Habit:** use prefixes with a separator, `$s_` and `$seq_`, so that no
prefix is the beginning of another one.

## 7. A copied rule stops receiving fixes

Remember that a third of the corpus is copies. Here is the same rule in two
places:

```
// a vendored copy, last commit in 2022
( uint16(0) == 0x6d5e and filesize < 1KB and ( 8 of them ) ) or ( all of them )

// the original, today
filesize < 1KB and 2 of them
```

The author fixed it. The copy never found out. I saw the same thing with an
imphash rule whose uppercase hashes were corrected upstream this year and are
still dead in a repository that vendors it.

**Habit:** do not paste rules into your repository. Pull them from the source
as a submodule or a scheduled sync, and keep your changes as a patch on top.
If you must copy, record the source commit in `meta` so that somebody can
diff it later.

## 8. Test the rule, and let the compiler help

Every case above passes the only test most rules ever get, which is "it
compiles". Three cheap checks would have caught all of them:

1. **A sample that must match.** If you do not have the malware, craft a file
   with the strings. A rule that cannot match its own strings is dead.
2. **A sample of the wrong format.** If the rule is meant for scripts, scan a
   script. This is the test that finds habit 4.
3. **`yr check` in CI.** It exits with 0 when clean, 1 on errors and 2 when
   there are only warnings, so a pipeline can refuse new warnings with no
   scripting. It works on rules written for YARA.

```
yr check --recursive rules/
```

## How much of this is out there

Outside of test fixtures I counted at least 23 distinct rules that are fully
or partly dead for reasons 1 to 3, plus the four from reason 4. "At least",
because for a few very large files I only kept totals.

In 80,000 rules that is a small number, and it should be read that way: the
people who publish rules are, on the whole, careful. But the distribution is
not even. The curated YARA Forge package has three of them in 11,873 rules.
The rest are in repositories that nobody has touched in years, and in copies
of rules whose originals were fixed long ago.

That is also where your own rules live if they have no tests and no CI. Not
in the curated package.

## Reproducing

The whole measurement is the YARA-X Python API in a loop:

```python
import collections, yara_x

compiler = yara_x.Compiler()
compiler.add_source(open("rules.yar", encoding="utf-8").read())
print(collections.Counter(w["code"] for w in compiler.warnings()))
```

Rule sets downloaded from the internet are untrusted input. Compile them,
never run anything that ships next to them.

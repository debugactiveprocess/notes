# Make the Code Disagree with Itself: Finding Correctness Bugs in a Regexp Engine I Did Not Write

I spent a few weeks contributing to [YARA-X](https://github.com/VirusTotal/yara-x), VirusTotal's Rust rewrite of YARA. The parts that mattered were four correctness bugs in its regexp engine. The parts that did not matter were the ones I found by reading.

That split turned out to be the whole lesson, so this note is about the method rather than the trip. The short version: in a mature codebase you did not write, you do not find bugs by reading it. You find them by making it disagree with itself. And the hard part is not the harness, it is choosing where to point it.

## The Oracle You Already Have

The reason testing someone else's engine is miserable is that you need to know the right answer. For a regexp engine on arbitrary input, nobody knows the right answer. You can write a few dozen cases by hand, which is what every project already has, and then you are done, because case number fifty costs the same as case number one.

YARA-X has a property that removes the problem entirely: it ships two regexp engines. `PikeVM` is a Thompson NFA simulation. `FastVM` is a faster, narrower engine that explores byte positions breadth first and only accepts patterns that qualify for it. A build-time feature decides whether `FastVM` is used at all: turn it off and every pattern goes through `PikeVM` instead. That switch is what turns the pair into an oracle, because it lets you run the identical program twice with a different engine underneath.

Two implementations of the same specification are a test oracle for free. Feed both the same pattern and the same data. They must produce the same matches. When they differ, you do not need to know which answer is right to know that something is broken.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/fig-1-free-oracle.dark.svg">
  <img alt="A usual test compares one engine's output against an expected output written by hand. A differential test feeds the same input to two implementations and compares them against each other, so there is no expected output to write." src="images/fig-1-free-oracle.light.svg">
</picture>

*The expected output is the expensive part of a test. Two implementations of the same thing make it disappear.*

In this case the whole oracle is a Cargo manifest. One crate, one source file, two builds:

```toml
[package]
name = "rediff"
edition = "2021"

[dependencies]
yara-x = { path = "../yara-x/lib", default-features = false, features = [
    "constant-folding",
    "exact-atoms",
] }

[features]
fast = ["yara-x/fast-regexp"]
```

```bash
cargo build --release --target-dir t-pike
cargo build --release --target-dir t-fast --features fast
```

Two binaries, identical code, different engine underneath. The program itself is unremarkable:

```rust
fn matches_of(pattern: &str, data: &[u8]) -> Result<Vec<String>, String> {
    let rule = format!("rule t {{ strings: $a = {} condition: $a }}", pattern);
    let rules = yara_x::compile(rule.as_str())
        .map_err(|e| format!("COMPILE_ERR {}", e).replace('\n', " "))?;

    let mut scanner = yara_x::Scanner::new(&rules);
    let res = scanner.scan(data).map_err(|e| format!("SCAN_ERR {:?}", e))?;

    let mut out = Vec::new();
    for rule in res.matching_rules() {
        for p in rule.patterns() {
            for m in p.matches() {
                let r = m.range();
                out.push(format!("{}:{}", r.start, r.end));
            }
        }
    }
    Ok(out)
}
```

One detail in the generator is worth more than all of the above, because getting it wrong wastes the entire campaign. Every generated pattern must contain a variable-length jump, something like `.*` or `.{2,7}`. Without one, the compiler resolves the pattern through literal or atom fast paths and never reaches a VM at all. You would generate a quarter million cases, get a clean run, and have tested nothing. More on that below, because it happened to me in a different form.

## What It Found

Four bugs, all of them wrong matches rather than crashes, which is the category that worries me most in a detection engine: it does not fail loudly, it quietly answers something else.

Here is the last and subtlest one. Two engines, same pattern, same nine bytes:

```console
$ t-pike/rediff one '/C0A.*(1x|1xy)/s' 433041610062317879
[0:8]

$ t-fast/rediff one '/C0A.*(1x|1xy)/s' 433041610062317879
[0:9]
```

The data is `C0A`, then `a\0b`, then `1xy`. The pattern's tail is an ordered alternation, so `1x` is tried first and it matches at offset 6. The match should end at 8. `FastVM` ends at 9, which means it took the second alternative.

The mechanism is specific, and it is the kind of thing I would never have guessed from reading:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/fig-2-exact-atom-bypass.dark.svg">
  <img alt="The pattern is split into a head and an alternation tail. The first alternative is verified and reports a match ending at offset 8. The second alternative carries a full-length atom marked exact, which skips verification and reports a match ending at offset 9, replacing the correct one because it is longer." src="images/fig-2-exact-atom-bypass.light.svg">
</picture>

*An exact atom is allowed to report its own span without running the VM. That shortcut is safe until a later alternative completely covers an earlier one.*

Before filing anything, I bisected the one knob that looked relevant, the size of the gap:

```text
.{0,199}   pike=[0:8]  fast=[0:8]   agree
.{0,200}   pike=[0:8]  fast=[0:8]   agree
.{0,201}   pike=[0:8]  fast=[0:9]   diverge
.{0,202}   pike=[0:8]  fast=[0:9]   diverge
```

Then I went and found the constant:

```rust
// lib/src/re/hir.rs
const PATTERN_CHAINING_THRESHOLD: u32 = 200;
```

The boundary lands exactly on it. Above the threshold the pattern is split into a chain, and the bug only exists in the chained form. That single fact is what made the report useful, because it told the maintainer which layer to look at and ruled out the layer that a previous fix had already touched.

I also ran the controls, which matter as much as the finding:

```text
/C0A.*(1xy|1x)/s     both [0:9]   # alternation reversed, no prefix shadowing
/C0A.*?(1x|1xy)/s    both [0:8]   # lazy, so no shortcut to take
```

If those had diverged too, my harness would have been the thing that was broken.

I did not send a patch. I did not know which layer was supposed to pick the winner, and guessing would have produced a plausible fix in the wrong place. I said so in the report. The maintainer fixed it himself with a change of about 190 lines to the `FastVM` compiler, and landed ten regression assertions with it, including the exact case above:

```rust
pattern_match!(r"/C0A.*(1x|1xy)/s", b"C0Aa\x00b1xy", b"C0Aa\x00b1x");
```

For scale: an earlier round of the same harness produced 515 divergences across 250,000 generated cases. After that round of fixes, the same campaign against the released version produced exactly one. This was it.

## Choosing Where to Point It

This is the part I would most want to read in someone else's post, and it is almost never there.

A differential harness is cheap to run and the search space is infinite, so the only thing that distinguishes a productive campaign from a waste of electricity is target selection. The rule that worked for me: point it at code that changed recently and has not shipped yet.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/fig-3-release-window.dark.svg">
  <img alt="A timeline. Code released in a version has already reached users, so a bug found there ships a fix. The eight fix commits landed after the release are not in anyone's hands yet, so a bug found there never reaches a user." src="images/fig-3-release-window.light.svg">
</picture>

*Fresh, unreleased code is the best target twice over: it is more likely to be wrong, and a bug caught there never reaches anybody.*

Both halves matter. Code that was rewritten last week has had the least exposure, so the probability of a live bug is highest. And a bug found before the release is a bug that never reaches a user, which is worth strictly more than the same bug found afterwards.

Concretely, the trigger for my last campaign was reading the commit log: eight fix commits in three days, two of them rewriting the same file, none of them in a release yet.

## And Then It Found Nothing

That campaign found no bugs. Eleven thousand seven hundred generated cases across seven invariants, zero divergences, zero panics:

```text
done:   950 ok,   50 rejected,  0 diverged,   0 panicked
heavy: 1000 ok,    0 rejected,  0 diverged,   0 panicked
cond:   500 ok,    0 skipped,   0 diverged,   0 panicked
undef:  232 checked,            0 violations, 0 panicked
```

I am including this because a note that only reports its hits teaches you nothing about picking targets. The reasoning that chose this target was sound and the answer was still no. That is the normal outcome, and the discipline it demands is the real content here.

Two things made the negative result worth having rather than worthless.

### The expectations came from the code's own documentation, not from me

My first version of the oracle compared the streaming scanner's matches against the matches of a whole-file scan, keeping the ones that fit inside a single block. That is wrong, and the project's own test suite says so: inside a truncated universe a greedy `.*` can legitimately stop earlier and produce a match the whole-file scan never reported. The documented model is that each block is its own universe. So the expectation became exactly that:

```rust
/// Each block is its own universe, so scanning that block on its own with the
/// normal scanner must give the same matches, shifted by the block's base.
fn expected(
    rules: &yara_x::Rules,
    data: &[u8],
    blocks: &[(usize, usize)],
    ctx: usize,
) -> Result<Vec<(usize, usize)>, String> {
    let mut v = Vec::new();
    for (start, end) in blocks {
        for m in scan_normally(rules, &data[*start..*end], ctx)? {
            v.push((m.start + *start, m.end + *start));
        }
    }
    v.sort_unstable();
    v.dedup();
    Ok(v)
}
```

Had I kept my own model, I would have produced a flood of false divergences and, worse, might have reported one.

### I proved the harness reached the code

A green run from a test that never executes the code under test is indistinguishable from a green run that means something. The rewritten code only runs when a single block holds many matches whose context ranges overlap, so I built that case deliberately and measured it:

```console
$ blkdiff dump '/\x4d\x5a.*\x50\x45/s' <64 bytes: ".." + "MZ."x20 + "PE"> 0-64 8
data=64 bytes, blocks=1, ctx=8, matches=20
  block 0-64: 20 matches, 19 overlapping expanded ranges
```

Twenty matches in one block, nineteen overlapping. The merge path runs. Only now does "zero divergences" mean the code is right rather than untested.

## Two Mistakes That Cost Real Work

Both were mine, both were avoidable, and both have the same root.

### I asserted a performance problem without measuring it

I opened a pull request adding a warning for greedy `.*`, on the grounds that it causes excessive backtracking. The maintainer replied that he agreed with the idea. Months later I finally measured, and the premise was false: YARA-X does not backtrack at all. `PikeVM` is an NFA simulation and `FastVM` explores positions breadth first. Neither has a backtracking stack to blow up. Greedy and lazy came out within noise of each other on a 63 MB input built to be the worst case.

Two people looked at that claim and neither checked it. I wrote it because it is true of the engines I had used before, and he agreed with the idea rather than the premise.

There is a real effect in that neighbourhood, and it took 90 bytes to show:

```console
$ printf 'foo line %d bar\n' 1 2 3 4 5 6    # 90 bytes

/foo.*bar/     [0:14, 15:29, 30:44, 45:59, 60:74, 75:89]
/foo.*bar/s    [0:89, 15:89, 30:89, 45:89, 60:89, 75:89]
/foo.*?bar/s   [0:14, 15:29, 30:44, 45:59, 60:74, 75:89]
```

Without the `s` modifier the dot stops at the newline and every match is 14 bytes. With it, every match runs to the last `bar` in the file. On a real sample that is the whole file instead of one line. That is a semantic surprise worth warning about, and it has nothing to do with performance. I rewrote the pull request around the thing I could demonstrate and told the maintainer plainly that he had agreed with a premise I got wrong. It is still open, and if he decides the narrower warning is not worth having, he will be right.

### I built on a coverage gap that was not a gap

I found that a deserialization entry point accepted input it did not validate, and treated it as a hole. It is not: that input is trusted by design, which the function's own safety documentation states. The project had made a deliberate threat model decision and I had read the code without reading the decision.

The root in both cases is the same, and it is the one piece of advice here I would give unconditionally: **read the project's stance before you build.** Not the code, the stance. What it promises, what it refuses to promise, and what it has already decided not to do. It lives in doc comments, in closed issues, and in the maintainer's replies to people who asked before you.

## Where Else to Look

Every pair below is a differential test with no expected output to write. If a codebase you work on has one of these, you already have an oracle:

- a fast path and a slow path for the same operation
- the same query with the cache enabled and disabled
- serialize, then deserialize, then serialize again
- a one-shot API and its streaming or incremental equivalent
- the optimized build and the reference build
- an operation applied in a batch versus one item at a time

The one-shot versus streaming pair is the one I would reach for first in most systems, because streaming code is usually written second, usually by someone reconstructing the invariants of the original, and almost never exercised as hard.

None of this requires understanding the codebase first. The oracle does not care whether you know how the engine works. It only cares that two things that must agree do not.

# Fonts

Embedded into the binary by `src/ui/mod.rs`. All three families are SIL Open Font License 1.1; the licence texts sit beside the files and must ship with them.

| File | Source |
| --- | --- |
| `InstrumentSans-*.ttf` | Fontsource static instances of Instrument Sans (Google Fonts) |
| `JetBrainsMono-*.ttf` | github.com/JetBrains/JetBrainsMono, `fonts/ttf` |
| `MartianMono-SemiBold.ttf` | github.com/evilmartians/mono, `fonts/ttf` |

**Modified:** `JetBrainsMono-SemiBold.ttf` ships with `usWeightClass` 472. cosmic-text only falls back to exact weights, so a 600 request skipped it and rendered a system sans. The OS/2 `usWeightClass` is set to 600; nothing else is changed.

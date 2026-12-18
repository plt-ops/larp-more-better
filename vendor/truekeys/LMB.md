# Private LMB embedding

Source copied from the working private Vodka integration: TrueKeys v0.5.2 plus logging PR #146 (96dee872), ordinary logging off. No experimental settings GUI. See VODKA.md for the embedding changes and LICENSE/THIRD-PARTY.md for attribution.

Select this private backend with LARP_INPUT_BACKEND=truekeys and LARP_TRUEKEYS=1; use LARP_RAWINPUT_THREAD=0 so the title window owns mouse input. Native LMB prompts are skipped for this backend. Existing bindings are never rewritten.

Build requires TrueKeys assets/meter/truekeys_meter.gfx and assets/keycaps/glyphs.bin from the same TrueKeys source version. Binary assets are locally staged, ignored by Git, and are not part of the lighting-only upstream branch.

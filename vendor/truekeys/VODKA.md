# Embedded TrueKeys

Vendored from FiveNine/truekeys, commit e3f72fd (v0.5.2), plus FiveNine/truekeys PR #146 (96dee872fb46e6fe22d22a634d598984645cb544). GPL-3.0-only; see LICENSE and THIRD-PARTY.md.

Local changes: build runtime as an rlib with the host allocator, omit freestanding CRT symbols, pass the original game import directory and a private config/log directory at startup, and recognize Vodka's selected backend without rewriting bindings.ini. Embedded startup also reports missing icon hooks as a launch error.

TrueKeys is active only in sessions explicitly selecting it. Controller sessions never start its runtime or replace action mappings. No controller behavior is added to TrueKeys.

Optional embedded-host timing observers record input/menu/log-flush wall times only when the host explicitly requests capture; control mappings and defaults are unchanged.

Ordinary logging defaults off, matching PR #146. Set logging = on in [options] to opt in. The experimental native Settings GUI is not included in this branch.

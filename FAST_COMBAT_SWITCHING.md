# FastCombatSwitching — FF7 Rebirth (Steam, Windows x64)

Automatically accelerates the combat character-switch camera transition, default
4x (0.75 s -> 0.1875 s). Both verified normal and consecutive switch paths
are supported. No F8/F10, Python, external controller, captures, game-file
patches or PAKs required. Requires UE4SS with Lua package.loadlib and
ExecuteInGameThread (same APIs used by the original experiment).

## Install

Close the game. For the packaged ZIP, extract the contained
`FastCombatSwitching` folder into `End/Binaries/Win64/ue4ss/Mods/`.
Remove/move UnrealProbe outside Mods first; the two mods share native sites.
Do not install them together. Start the game normally. In UE4SS.log look for
`[FastCombatSwitching] 4x active`. A one-line startup status file is also
written beside the DLL. No gameplay recording is performed.

From source (local Windows LLVM and Windows SDK required):
```powershell
cd F:\dev\ff7r
git pull --ff-only origin main
powershell -NoProfile -ExecutionPolicy Bypass -File .\UNINSTALL.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\DEPLOY_FAST_SWITCH.ps1
```
Use `-Speed 2` (integer 1–8, 1 disabled) to choose another speed on deploy.
Or edit the installed `Scripts/config.lua` and restart the game.
These scripts refuse an unsupported executable, a running game, an
unowned installation or a conflicting mod. No mods.txt changes.

Build a ZIP locally with
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\PACK_FAST_SWITCH.ps1
```
Output: `dist/FastCombatSwitching.zip`. Recipients need UE4SS but no
compiler. Build tools may be overridden with -LLVMBin and -SDKRoot.

## Compatibility and limits

Only executable SHA-256
`752807180c4ed919667ff0ec163046410187e873888dd75248e78aaa72e363dc`
is supported. The native adapter verifies the disk fingerprint, loaded
image identity, original bytes and call targets; conflicting hooks fail
closed. Process-lifetime installation, not hot-reloadable. Close the
game before disabling, switching versions or uninstalling:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\UNINSTALL_FAST_SWITCH.ps1
```

Original trial evidence: 49/49 accelerated switch initializations, zero
rejections/drops in the latest supplied capture; two verified caller
paths (6651c63). Standalone preserves the same timing/coherence checks,
native init pairing and fresh XInput D-pad left/right edge (250 ms).
It does not promise keyboard or non-XInput support, nor a universal
battle-state predicate. Timing writes occur only in the observed
initialization callback, not continuously: duration +0x18 and remaining
+0x24, once per fresh 0.75-second initialization. Easing, normalized
progress, spatial offsets and other game values are not changed. New
module identities require a fresh valid init; old heap addresses are never
followed. Writes remain on the first verified camera thread; the bounded
32-module ownership table refuses new identities when full. A non-switch
init can restore an owned scaled module when safe.
No shutdown-time heap writes; exiting the game removes the in-memory
patch. The final trial's stop-time restoration was not safe, hence the
standalone intentionally has no in-process unload/reload.

Source packaging does not imply a live standalone game test; test the
installed mod in battle, including rapid switches, battle exit/re-entry,
ordinary movement, lock-on, abilities and menus before wider distribution.

Local release regression command (LLVM/SDK, Python and MSYS2 g++):
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\test_fast_switch.ps1
```

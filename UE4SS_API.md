# UE4SS API verification
The framework is based on documented UE4SS Lua APIs and reviewed upstream source.
Checked upstream v3.0.1 commit `d935b5b23bac03b65c14ae38382b02007204cc2e`
and main snapshot `5ae7451eb12d2af09bc084e37ea5b11c58ac5d7d`.
The supplied Rebirth log identifies **3.0.1 Beta c0a8d4c**. The baseline sampler
worked; revised discovery is not yet runtime-tested. Capability checks fail closed if mandatory globals are absent.

- [RegisterHook](https://docs.ue4ss.com/lua-api/global-functions/registerhook.html)
  and [UnregisterHook](https://docs.ue4ss.com/lua-api/global-functions/unregisterhook.html):
  UFunction must exist; receive remote parameter wrappers; return no value to
  avoid overriding game return; retain both IDs to unregister. Source:
  [v3.0.1 LuaMod.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/d935b5b23bac03b65c14ae38382b02007204cc2e/UE4SS/src/Mod/LuaMod.cpp),
  [main LuaMod.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/5ae7451eb12d2af09bc084e37ea5b11c58ac5d7d/UE4SS/src/Mod/LuaMod.cpp).
  Native hooks have two callbacks; script hooks share IDs and use the first
  callback. Source checks actual native/function flags, not simply path prefix.
- [ForEachUObject](https://docs.ue4ss.com/dev/lua-api/global-functions/foreachuobject.html):
  both reviewed source versions return LoopAction::Continue regardless of Lua
  callback return, hence traversal is not abortable via this API.
- [UStruct](https://docs.ue4ss.com/v4.0.0/lua-api/classes/ustruct.html):
  GetSuperStruct, ForEachProperty, ForEachFunction, true stops member iteration.
  [v3.0.1 LuaUStruct.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/d935b5b23bac03b65c14ae38382b02007204cc2e/UE4SS/src/LuaType/LuaUStruct.cpp)
  and [main LuaUStruct.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/5ae7451eb12d2af09bc084e37ea5b11c58ac5d7d/UE4SS/src/LuaType/LuaUStruct.cpp).
- [UObject](https://docs.ue4ss.com/lua-api/classes/uobject.html),
  [Property](https://docs.ue4ss.com/dev/lua-api/classes/property.html):
  GetFullName, GetClass, IsClass, reflected member indexing, property GetFName
  and GetFullName. Read values only; no setter, arbitrary UFunction call or
  raw property pointer access.
- [FindFirstOf](https://docs.ue4ss.com/lua-api/global-functions/findfirstof.html):
  locates a non-default instance by short class name; not a guarantee of
  active player instance. [StaticFindObject](https://docs.ue4ss.com/lua-api/global-functions/staticfindobject.html):
  verifies a full path resolves to a loaded UFunction before hook registration.
- [RegisterKeyBind](https://docs.ue4ss.com/dev/lua-api/global-functions/registerkeybind.html)
  and [ExecuteInGameThread](https://docs.ue4ss.com/dev/lua-api/global-functions/executeingamethread.html):
  key handlers enqueue game-thread work. [LoopAsync](https://docs.ue4ss.com/dev/lua-api/global-functions/loopasync.html):
  older compatible scheduler, deprecated in current upstream. Reused intentionally
  because v3.0.1 provides it; the asynchronous callback schedules game-thread
  sampling and never reads game objects directly. On current versions a newer
  cancellable game-thread loop API exists.
- [Creating a Lua mod](https://github.com/UE4SS-RE/RE-UE4SS/blob/main/docs/guides/creating-a-lua-mod.md):
  Mods/<name>/Scripts/main.lua. [Main UE4SSProgram.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/5ae7451eb12d2af09bc084e37ea5b11c58ac5d7d/UE4SS/src/UE4SSProgram.cpp)
  explicitly starts mods with enabled.txt, in addition to mods.txt. LuaMod.cpp
  configures its Scripts directory on package.path.


## Exact installed-build upstream review (c0a8d4c)
Full source commit: `c0a8d4cb259dccb8d7b58aec8b89e51c97222f9b`.
- [LuaUStruct.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/LuaType/LuaUStruct.cpp):
  both native member enumerators exist but the supplied traceback shows failure
  even when not nested in a global iterator. Neither is called by v4.
- [LuaUObject.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/LuaType/LuaUObject.cpp)
  supports GetClass and reflected member indexing; used for bounded named reads.
- [LuaMod.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/Mod/LuaMod.cpp):
  StaticFindObject resolves already-loaded objects. GenerateSDK writes CXXHeaderDump
  under the working directory; DumpAllObjects writes UE4SS_ObjectDump.txt using
  the configured output directory. The probe does not invoke either dumper.
- [Built-in Keybinds](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/assets/Mods/Keybinds/Scripts/main.lua):
  Ctrl+H calls GenerateSDK(), Ctrl+J calls DumpAllObjects().
- [Dumpers documentation at c0a8d4c](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/docs/feature-overview/dumpers.md):
  generated .hpp per package and blueprint; object paths, owner and class metadata.
  Both force-load settings default to 0; keep them off to avoid forced asset loads.
- [Generator.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/SDKGenerator/Generator.cpp)
  emits class/struct declarations with public inheritance, field declarations and
  optional offset/size comments, and one-line function declarations.
- [ObjectToString.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/ObjectDumper/ObjectToString.cpp)
  emits full names and hexadecimal metadata; the Python parser discards addresses.
- [GUI Dumpers.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/GUI/Dumpers.cpp)
  exposes Dump CXX Headers, also writing CXXHeaderDump.

These are source-verified facilities, not a claim that a dump has been run on
the user's game. Local mock tests use source-shaped generated header/dump
fixtures. SDK output is reflected metadata, not complete native C++ code.

## v6 DataTable and typed-array compatibility

Exact upstream c0a8d4c:
- [DataTables devlog](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/docs/devlogs/datatables-in-ue4ss.md)
  explains why the wildcard GetDataTableRowFromName custom thunk needs a
  correctly populated FFrame property. Do not call it from the Lua probe.
  Native GetRowMap/TMap examples in that document are not Lua APIs.
- [LuaUObject.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/LuaType/LuaUObject.cpp)
  implements reflected struct/array reads and Lua table out parameters for
  ordinary UFunctions. The typed GetDataTableRowNames(UDataTable*, TArray<FName>&)
  helper is gated on the generated SDK signature and exact loaded function/CDO.
  RowStruct itself is read by name when accessible.
- [LuaTArray.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/LuaType/LuaTArray.cpp)
  exposes GetArrayNum and 1-based indexing. Its out-of-range path can grow
  the array; v6 indexes only within the actual count, capped at 16.
- [FName documentation](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/docs/lua-api/classes/fname.md)
  confirms ToString for the copied row-name array.
- [FindAllOf documentation](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/docs/lua-api/global-functions/findallof.md)
  confirms a whole class instance search is possible; v6 deliberately avoids
  it and uses exact paths from the existing object dump, not a broad runtime scan.

Mock tests cover typed arrays and direct struct reads, explicit unsupported
maps, row-name helper gating, zero gameplay changes and unchanged v5 polling.
The actual game-specific object layouts and row helper runtime behavior are
not yet tested in Rebirth. If the game exposes only native maps, this revision
reports the limitation rather than guessing memory layouts.

## v7 storage and getter evidence

No new native API is introduced. Exact loaded UFunction identity checks reuse
StaticFindObject, IsValid and GetFullName from the documented c0a8d4c API.
Declared primitive properties and typed structs use the existing named
UObject/UScriptStruct indexing path. FName conversion reuses ToString.
A generated accessor declaration, even a method named Get or a const
reference parameter, does not prove the implementation is read-only or the
required accessor instance is available. v7 therefore records complete
signatures and resolves selected getter identities without invoking them.
The only supported invocation in data discovery remains the separately
gated ordinary typed Engine GetDataTableRowNames helper described above.
Container metadata does not cause a TMap or raw pointer read. This revision
does not claim game-specific getter safety or live row access.

## v10 exact-build leader module API review

At c0a8d4cb259dccb8d7b58aec8b89e51c97222f9b:
- [LuaUObject.hpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/include/LuaType/LuaUObject.hpp):
  ObjectBase GetAddress returns the underlying remote C++ object's uintptr_t
  as a Lua integer, not the address of the wrapper or the vtable. IsValid
  checks the pointer for non-null; it is not a lifetime guarantee.
- [LuaMod.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/Mod/LuaMod.cpp):
  FindAllOf takes a short class name, returns nil or a 1-indexed table of
  UObject wrappers. It can traverse the object list internally, so it is
  used only at bounded observation points, never continuously at 16 ms.
- [UObject docs](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/docs/lua-api/classes/uobject.md):
  GetClass, GetFullName, GetAddress and named property reads.
- [FindAllOf docs](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/docs/lua-api/global-functions/findallof.md):
  non-default instance search. Exact class and non-CDO filtering is repeated
  by the probe. No native member iteration or guessed property offsets.

No verified Lua API exposes the raw native vptr. Use the optional external
64-bit Windows Python reader instead of injecting a DLL. It requests only
PROCESS_VM_READ and PROCESS_QUERY_LIMITED_INFORMATION. It checks the process
image path, loaded PE headers against the disk PE, read-only image section
membership of the primary x64 vptr candidate, executable-image vtable slots,
and a stable repeated vptr read. The UClass candidate is checked separately.
This is a snapshot, not proof of object lifetime or a particular virtual
function's semantics. A missing or unreflected field is reported as missing;
Lua numeric values alone do not prove C++ float type or field offset.

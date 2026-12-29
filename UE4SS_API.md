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


## Exact installed-build upstream review
- [c0a8d4c LuaUStruct.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/LuaType/LuaUStruct.cpp):
  GetSuperStruct and both member enumerators exist. Call them directly, outside
  ForEachUObject callbacks. The observed failure is inside the native iterator;
  the exact cause has not been established.
- [LuaUClass.hpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/include/LuaType/LuaUClass.hpp)
  uses UStruct as Super; [LuaUObject.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/LuaType/LuaUObject.cpp)
  auto-constructs UClass wrappers and GetClass uses UClass::construct.
- [LuaUObject.hpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/include/LuaType/LuaUObject.hpp):
  Reflection():GetProperty(name) is a named lookup, not an enumeration API.
  F6 records its observed result for the candidate top-level paths where available.
- [LuaMod.cpp](https://github.com/UE4SS-RE/RE-UE4SS/blob/c0a8d4c/UE4SS/src/Mod/LuaMod.cpp):
  StaticFindObject(path) auto-constructs an object wrapper; used only for exact
  class re-resolution and named UFunction candidates. ForEachUObject is not used
  in the revised F6 path. No unsupported cast or raw offset is introduced.

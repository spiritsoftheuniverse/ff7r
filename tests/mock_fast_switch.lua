-- Exercise the real UE4SS bootstrap without loading a native DLL.
local actual_open,actual_dofile,actual_print=io.open,dofile,print
local config,conflict,status,starts,messages,scheduled
local function reset(speed,has_conflict)
    config={speed=speed}; conflict=has_conflict; status=nil
    starts={}; messages={}; scheduled=0
end
io.open=function(path,mode)
    if path:find('UnrealProbe',1,true) then
        if not conflict then return nil end
    elseif path:find('startup.status.txt',1,true) then
        if not status then return nil end
    elseif not path:find('config.lua',1,true) and not path:find('FastCombatSwitching.dll',1,true) then
        return actual_open(path,mode)
    end
    return {close=function() end,read=function() return status end}
end
dofile=function(path)
    if path:find('config.lua',1,true) then return config end
    return actual_dofile(path)
end
os.remove=function() status=nil; return true end
package.loadlib=function(path,symbol)
    assert(path:find('FastCombatSwitching.dll',1,true))
    return function() starts[#starts+1]=symbol; status='active' end
end
ExecuteInGameThread=function(fn) scheduled=scheduled+1; fn() end
print=function(s) messages[#messages+1]=s end
local script='FastCombatSwitching/Scripts/main.lua'
reset(4,false); actual_dofile(script)
assert(scheduled==1 and starts[1]=='FastCombatSwitchingStart4')
assert(messages[1]:find('4x active',1,true))
reset(8,false); actual_dofile(script); assert(starts[1]=='FastCombatSwitchingStart8')
reset(1,false); actual_dofile(script); assert(scheduled==0 and #starts==0)
reset(4,true); actual_dofile(script); assert(scheduled==0 and messages[1]:find('conflict',1,true))
reset(0,false); actual_dofile(script); assert(scheduled==0 and messages[1]:find('Invalid config',1,true))
reset(3.5,false); actual_dofile(script); assert(scheduled==0)
actual_print('FastCombatSwitching Lua bootstrap mock passed')

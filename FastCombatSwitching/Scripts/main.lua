local function log(msg) print('[FastCombatSwitching] '..msg) end
local function read(path)
    local f=io.open(path,'rb'); if not f then return nil end
    local s=f:read('*a'); f:close(); return s
end
local function exists(path)
    local f=io.open(path,'rb'); if not f then return false end
    f:close(); return true
end
local dirs={}
if debug and debug.getinfo then
    local src=debug.getinfo(1,'S').source
    if src and src:sub(1,1)=='@' then
        local dir=src:sub(2):gsub('\\','/'):match('^(.*)/[^/]+$')
        if dir then dirs[#dirs+1]=dir end
    end
end
dirs[#dirs+1]='ue4ss/Mods/FastCombatSwitching/Scripts'
dirs[#dirs+1]='Mods/FastCombatSwitching/Scripts'
local scripts
for _,dir in ipairs(dirs) do
    if exists(dir..'/config.lua') and exists(dir..'/../Native/FastCombatSwitching.dll') then
        scripts=dir; break
    end
end
if not scripts then log('Installation incomplete: config or DLL missing'); return end
-- Conservative: even an inactive UnrealProbe installation must be removed.
local sibling=scripts..'/../../UnrealProbe'
if exists(sibling..'/Scripts/main.lua') or exists(sibling..'/enabled.txt') or
   exists(sibling..'/Native/UnrealProbeNativeTracer.dll') then
    log('UnrealProbe conflict; uninstall or move it outside Mods and restart'); return
end
local ok,cfg=pcall(dofile,scripts..'/config.lua')
local speed=ok and type(cfg)=='table' and cfg.speed
if type(speed)~='number' or speed%1~=0 or speed<1 or speed>8 then
    log('Invalid config: speed must be an integer 1..8'); return
end
if speed==1 then log('Disabled (1x)'); return end
if not package or type(package.loadlib)~='function' or type(ExecuteInGameThread)~='function' then
    log('Required UE4SS Lua APIs unavailable'); return
end
local native=scripts..'/../Native'
local start,err=package.loadlib(native..'/FastCombatSwitching.dll','FastCombatSwitchingStart'..speed)
if not start then log('DLL load failed: '..tostring(err)); return end
-- Install on the game thread, once, at startup rather than during play.
ExecuteInGameThread(function()
    os.remove(native..'/startup.status.txt')
    local success,why=pcall(start)
    if not success then log('Startup failed: '..tostring(why)); return end
    local status=read(native..'/startup.status.txt') or 'status_unavailable'
    log(status=='active' and (speed..'x active; restart to change or disable') or status)
end)

local R = require('probe.reflection')
local Recorder = require('probe.recorder')
local Hooks = require('probe.hooks')
local array = require('probe.json').array
local ok, config = pcall(require, 'local_config')
if not ok or type(config) ~= 'table' or type(config.capture_dir) ~= 'string' then
    print('[UnrealProbe] missing or invalid local_config; run DEPLOY.ps1: '..tostring(config))
    return
end
for _, api in ipairs({'RegisterKeyBind','ExecuteInGameThread','LoopAsync','ForEachUObject',
    'FindFirstOf','StaticFindObject','RegisterHook','UnregisterHook'}) do
    if type(_G[api]) ~= 'function' then
        print('[UnrealProbe] required UE4SS API missing: '..api); return
    end
end
local profile = require(config.profile or 'profiles.rebirth_camera')
local interval = math.max(16, math.min(1000, tonumber(config.interval_ms) or 100))
local mode = config.sample_mode or 'minimal'
local cached = {}
local perf = {polls=0, clock_s=0, max_clock_s=0}
local minimal = {['CameraCachePrivate.POV.Location.X']=true,['CameraCachePrivate.POV.Location.Y']=true,['CameraCachePrivate.POV.Location.Z']=true,['CameraCachePrivate.POV.Rotation.Yaw']=true,['Pawn']=true}
if config.sample_classes then
    for _, spec in ipairs(profile.samples) do
        local original = spec.class
        spec.class = config.sample_classes[original] or original
        if spec.via then
            if spec.class ~= original then spec.via = nil
            else spec.via.class = config.sample_classes[spec.via.class] or spec.via.class end
        end
    end
end
local capture = Recorder.new(6000, 8*1024*1024, 16384, true)
local discovery = Recorder.new(600, 4*1024*1024, 65536)
local marker, serial, pending, sample_index = 0, 0, false, 0
local capture_hooks, started, generation, exported = array(), nil, 0, false
local capture_hook_status = array()
local function log(msg) print('[UnrealProbe] '..msg) end
local function emit(kind,data) capture:add(kind,data) end
local tracer = Hooks.new(emit, 12, 8, function()
    return capture.active
end)
local function on_game(fn)
    local scheduled, err = pcall(ExecuteInGameThread, function()
        local passed, why = pcall(fn)
        if not passed then log(tostring(why)) end
    end)
    if not scheduled then log('game-thread scheduling failed: '..tostring(err)) end
    return scheduled
end
local function export(r, label, meta)
    serial=serial+1
    local name = string.format('%s_%s_%06d_%03d.jsonl', label, os.date('%Y%m%d-%H%M%S'),
        math.floor((os.clock()%1000)*1000), serial)
    local path = config.capture_dir..'/'..name
    meta.profile = profile.id
    meta.clock_note = 'unix_s is coarse wall time; lua_clock_s is platform-dependent Lua os.clock; sequence is canonical'
    local saved, err = r:export(path, meta)
    if saved then log('exported '..path) else log('export failed: '..tostring(err)) end
    return saved
end
local function resolve()
    cached={}
    local resolved={}
    local function find(class)
        if resolved[class]==nil then resolved[class]=R.safe(FindFirstOf,class) or false end
        return resolved[class]
    end
    if mode=='empty' then return end
    for _,spec in ipairs(profile.samples) do
        local obj,method
        if spec.via then
            obj=R.field(find(spec.via.class),spec.via.field)
            if R.valid(obj) then method=spec.via.class..'.'..spec.via.field end
        end
        if not method then obj=find(spec.class); method='FindFirstOf' end
        local paths={}
        for _,path in ipairs(spec.paths) do
            local k=table.concat(path,'.')
            if mode=='full' or minimal[k] then paths[#paths+1]={key=k,path=path} end
        end
        cached[#cached+1]={class=spec.class,obj=obj,name=R.name(obj),method=method,paths=paths}
    end
end
local function sample()
    local t=os.clock()
    sample_index=sample_index+1
    for _,entry in ipairs(cached) do
        local row={requested_class=entry.class,resolution=entry.method,sample_index=sample_index,fields={},missing=array()}
        if entry.name and R.valid(entry.obj) then
            row.object=entry.name
            for _,p in ipairs(entry.paths) do
                local v=R.read(entry.obj,p.path)
                if v~=nil then row.fields[p.key]=v else row.missing[#row.missing+1]=p.key end
            end
        end
        emit('sample',row)
    end
    local elapsed=os.clock()-t
    perf.polls=perf.polls+1
    perf.clock_s=perf.clock_s+elapsed
    perf.max_clock_s=math.max(perf.max_clock_s,elapsed)
end
local function stop(reason)
    if not capture.active then return end
    emit('recording_stop',{reason=reason})
    capture.active=false
    cached={}
    log('stopped: '..#capture.lines..' events, '..capture.dropped..' dropped; F10 exports')
end
local function bind(key, fn)
    RegisterKeyBind(Key[key], function() on_game(fn) end)
end
bind('F6', function()
    if capture.active then log('stop recording before discovery'); return end
    discovery:reset()
    local success, err = pcall(R.discover, profile,
        {inspect=250000,classes=100,objects=350,members=100},
        function(k,v) discovery:add(k,v) end)
    if not success then discovery:add('error',{message=R.text(tostring(err))}) end
    discovery.active=false
    export(discovery,'discovery',{mode='reflection', success=success})
end)
bind('F7', function()
    if capture.active then log('stop recording before changing hooks'); return end
    if #tracer:list()>0 then tracer:remove(); log('remaining hooks: '..#tracer:list()); return end
    local paths={}
    for _, p in ipairs(config.extra_hooks or {}) do paths[#paths+1]=p end
    for _, p in ipairs(profile.hooks) do paths[#paths+1]=p end
    log('registered hooks: '..tracer:install(paths))
end)
bind('F8', function()
    if capture.active then stop('manual'); return end
    if started and not exported then log('export previous capture with F10 before starting another'); return end
    generation=generation+1
    resolve(); perf={polls=0,clock_s=0,max_clock_s=0}
    capture:reset(); marker=0; sample_index=0; started=os.time(); capture_hooks=tracer:list(); capture_hook_status=tracer.status; exported=false
    emit('recording_start',{hooks=capture_hooks, hook_status=capture_hook_status, interval_ms=interval})
    log('recording started')
end)
bind('F11', function()
    if capture.active then log('stop recording before changing mode'); return end
    mode=mode=='minimal' and 'empty' or mode=='empty' and 'full' or 'minimal'
    log('sample mode: '..mode)
end)
bind('F9', function()
    if not capture.active then log('start recording first'); return end
    marker=marker+1; emit('marker',{label='manual', index=marker}); log('marker '..marker)
end)
bind('F10', function()
    if not started then log('no capture yet'); return end
    stop('export')
    exported = export(capture,'capture',{mode='trace', sample_mode=mode, performance=perf, started_unix_s=started, hooks=capture_hooks,
        hook_status=capture_hook_status, sample_interval_ms=interval, max_events=capture.limit, max_bytes=capture.max_bytes})
end)
-- Compatibility scheduler for UE4SS 3.x / Rebirth builds; only one queued task.
LoopAsync(interval,function()
    if not capture.active or pending then return false end
    pending=true
    local token=generation
    local scheduled=on_game(function()
        pending=false
        if not capture.active or token~=generation then return end
        if os.time()-started >= 120 or #capture.lines >= capture.limit or capture.bytes >= capture.max_bytes then
            stop('duration_or_capacity'); return
        end
        sample()
    end)
    if not scheduled then pending=false end
    return false
end)
log('ready: F6 discovery, F7 hooks, F8 start/stop, F9 marker, F10 export, F11 cycle minimal/empty/full')

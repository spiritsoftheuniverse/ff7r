local R = require('probe.reflection')
local Data = require('probe.data')
local Leader = require('probe.leader')
local Recorder = require('probe.recorder')
local Hooks = require('probe.hooks')
local Clock = require('probe.clock')
local Native = require('probe.native')
local array = require('probe.json').array
local ok, config = pcall(require, 'local_config')
if not ok or type(config) ~= 'table' or type(config.capture_dir) ~= 'string' then
    print('[UnrealProbe] missing or invalid local_config; run DEPLOY.ps1: '..tostring(config))
    return
end
for _, api in ipairs({'RegisterKeyBind','ExecuteInGameThread','LoopAsync',
    'FindFirstOf','StaticFindObject','RegisterHook','UnregisterHook'}) do
    if type(_G[api]) ~= 'function' then
        print('[UnrealProbe] required UE4SS API missing: '..api); return
    end
end
local profile = require(config.profile or 'profiles.rebirth_camera')
local interval = math.max(16, math.min(1000, math.floor(tonumber(config.interval_ms) or 16)))
local mode = config.sample_mode or 'transition'
local duration = math.max(1,math.min(120,math.floor(tonumber(config.duration_s) or 20)))
local recorded_mode, last_pawn, discovered = nil,nil,{}
local scheduler_errors=0
local leader, capture_id
local cached = {}
local perf = {polls=0, clock_s=0, max_clock_s=0}
local transition = {['CameraCachePrivate.POV.FOV']=true,BlendTimeToGo=true,['CameraCachePrivate.TimeStamp']=true,['ViewTarget.Target']=true,['PendingViewTarget.Target']=true,['PendingViewTarget.POV.Location.X']=true,['PendingViewTarget.POV.Location.Y']=true,['PendingViewTarget.POV.Location.Z']=true,['BlendParams.BlendTime']=true,['BlendParams.BlendExp']=true,['BlendParams.BlendFunction']=true}
local minimal = {['CameraCachePrivate.POV.Location.X']=true,['CameraCachePrivate.POV.Location.Y']=true,['CameraCachePrivate.POV.Location.Z']=true,['CameraCachePrivate.POV.Rotation.Yaw']=true,['Pawn']=true}
if config.sample_classes then
    for _, spec in ipairs(profile.samples) do
        local override = config.sample_classes[spec.class] or config.sample_classes[spec.fallback]
        if override and override~=spec.class then
            spec.class=override
            if spec.via then spec.via=nil end
        end
        if spec.via then
            spec.via.class=config.sample_classes[spec.via.class] or config.sample_classes[spec.via.fallback] or spec.via.class
        end
    end
end
local capture = Recorder.new(20000, 32*1024*1024, 16384, true)
local discovery = Recorder.new(600, 4*1024*1024, 65536)
local marker, serial, pending, sample_index = 0, 0, false, 0
local capture_hooks, started, generation, exported = array(), nil, 0, false
local capture_hook_status = array()
local function log(msg) print('[UnrealProbe] '..msg..'\n') end
local function emit(kind,data) capture:add(kind,data) end
local native = Native.new(config)
local function native_clock()
    if native.clock and native.state=='recording' then return Clock.read(native.clock) end
    if not config.native_root then return Clock.read(config.capture_dir..'/native_clock_shared.bin') end
end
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
    if label=='capture' and capture_id then name='capture_'..capture_id..'.jsonl' end
    local path = config.capture_dir..'/'..name
    meta.profile = profile.id
    meta.probe_revision = 'unified-f8-v1'
    meta.clock_note = 'unix_s is coarse wall time; lua_clock_s is platform-dependent Lua os.clock; sample/marker native_clock carries shared tracer QPC+UTC timebase when present; sequence is canonical'
    local saved, err = r:export(path, meta)
    if saved then log('exported '..path) else log('export failed: '..tostring(err)) end
    return saved
end
local function resolve()
    cached={}
    if mode=='empty' then return end
    for _,entry in ipairs(R.resolve(profile)) do
        local spec,paths,seen=entry.spec,{},{}
        local function add(path)
            local k=table.concat(path,'.')
            if not seen[k] then paths[#paths+1]={key=k,path=path}; seen[k]=true end
        end
        for _,path in ipairs(spec.paths) do
            local k=table.concat(path,'.')
            if mode=='full' or minimal[k] or (mode=='transition' and (transition[k] or k=='MainCameraActor' or k:match('^MainCameraActor%.RootComponent%.') or k:match('^Pawn%.RootComponent%.') or k:match('^CameraCachePrivate%.POV%.Rotation%.'))) then add(path) end
        end
        if mode=='full' or mode=='transition' then
            for _,path in ipairs(discovered[spec.class] or {}) do add(path) end
        end
        cached[#cached+1]={class=spec.class,obj=entry.obj,name=entry.name,method=entry.method,paths=paths}
        log('resolved '..spec.class..': '..(entry.name or 'not found'))
    end
end
-- Prefix memoization lives only within one sample: shared POV/location reads
-- happen once per poll; no remote struct wrapper is carried across samples.
local function sample()
    local t=os.clock()
    sample_index=sample_index+1
    local pawn_changed=false
    local clock=native_clock()
    for _,entry in ipairs(cached) do
        local row={requested_class=entry.class,resolution=entry.method,sample_index=sample_index,native_clock=clock,fields={},missing=array()}
        if entry.name and R.valid(entry.obj) then
            row.object=entry.name
            local memo={}
            local function read(p)
                local obj,key=entry.obj,''
                for _,part in ipairs(p.path) do
                    key=key..'.'..part
                    if memo[key]==nil then
                        local v=R.field(obj,part)
                        memo[key]={value=v}
                    end
                    obj=memo[key].value
                    if obj==nil then return nil end
                end
                return R.scalar(obj)
            end
            for _,p in ipairs(entry.paths) do
                local v=read(p)
                if v~=nil then row.fields[p.key]=v else row.missing[#row.missing+1]=p.key end
            end
        else
            for _,p in ipairs(entry.paths) do row.missing[#row.missing+1]=p.key end
        end
        emit('sample',row)
        local pawn=row.fields.Pawn
        if type(pawn)=='string' then
            if last_pawn and pawn~=last_pawn then
                marker=marker+1
                pawn_changed=true
                emit('marker',{label='pawn_change',index=marker,from=last_pawn,to=pawn,sample_index=sample_index,native_clock=clock})
            end
            last_pawn=pawn
        elseif row.fields.Pawn==nil and entry.class then
            -- Do not invent a switch across an unresolved controller sample.
            for _,p in ipairs(entry.paths) do if p.key=='Pawn' then last_pawn=nil; break end end
        end
    end
    if leader then leader:poll(sample_index,pawn_changed,marker) end
    local elapsed=os.clock()-t
    perf.polls=perf.polls+1
    perf.clock_s=perf.clock_s+elapsed
    perf.max_clock_s=math.max(perf.max_clock_s,elapsed)
end
local function stop(reason)
    if not capture.active then return end
    emit('recording_stop',{reason=reason,native_clock=native_clock()})
    local status=native:stop()
    emit('native_status',{status=status,output=native.output})
    log('native: '..tostring(status))
    capture.active=false
    cached={}
    leader=nil
    log('stopped: '..#capture.lines..' events, '..capture.dropped..' dropped; F10 exports')
end
local function bind(key, fn)
    RegisterKeyBind(Key[key], function() on_game(fn) end)
end
bind('F6', function()
    if capture.active then log('stop recording before discovery'); return end
    discovery:reset()
    log('targeted discovery started')
    local success, err = pcall(R.discover, profile,
        {objects=16},
        function(k,v) discovery:add(k,v) end, config.sdk_plan)
    if success then discovered=err else discovery:add('error',{message=R.text(tostring(err))}) end
    local data_ok, data_err=pcall(Data.discover,config.sdk_plan,function(k,v) discovery:add(k,v) end)
    if not data_ok then discovery:add('error',{stage='data_discovery',message=R.text(tostring(data_err))}) end
    discovery.active=false
    export(discovery,'discovery',{mode='named_fields', success=success,data_success=data_ok})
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
    local prior_native=native:status()
    if prior_native=='exporting' then log('native export finishing; retry F8 shortly'); return end
    if prior_native=='restore_failed' or prior_native=='restart_required' then log('native hook restoration failed; close game before recording again'); return end
    generation=generation+1
    local resolve_start=os.clock()
    resolve(); recorded_mode=mode; last_pawn=nil; scheduler_errors=0; perf={polls=0,clock_s=0,max_clock_s=0,resolve_clock_s=os.clock()-resolve_start,skipped_pending=0,max_queue_clock_s=0}
    capture:reset(); marker=0; sample_index=0; started=os.time(); capture_hooks=tracer:list(); capture_hook_status=tracer.status; exported=false
    capture_id=string.format('%s_%06d_%03d',os.date('%Y%m%d-%H%M%S'),math.floor((os.clock()%1000)*1000),generation)
    local native_status=native:start(capture_id)
    emit('native_status',{status=native_status,output=native.output})
    log('native: '..tostring(native_status))
    started=os.time()
    leader=nil
    if config.leader_probe and mode~='empty' then
        local path=config.capture_dir..'/leader_'..capture_id..'.jsonl'
        -- Refuse reuse of a previous sidecar.
        local old=io.open(path,'rb')
        if old then old:close(); emit('leader_status',{status='sidecar_exists'})
        else leader=Leader.new(path,capture_id,emit,interval) end
    end
    emit('recording_start',{capture_id=capture_id,leader_probe=leader~=nil,hooks=capture_hooks, hook_status=capture_hook_status, interval_ms=interval,sample_mode=recorded_mode,duration_s=duration,native_clock=native_clock()})
    log('recording started: '..recorded_mode..' / '..interval..' ms / '..duration..' s')
end)
bind('F11', function()
    if capture.active then log('stop recording before changing mode'); return end
    mode=mode=='transition' and 'minimal' or mode=='minimal' and 'empty' or mode=='empty' and 'full' or 'transition'
    log('sample mode: '..mode)
end)
bind('F9', function()
    if not capture.active then log('start recording first'); return end
    marker=marker+1; emit('marker',{label='manual', index=marker, native_clock=native_clock()}); log('marker '..marker)
end)
bind('F10', function()
    if not started then log('no capture yet'); return end
    stop('export')
    log('native export status: '..tostring(native:status()))
    exported = export(capture,'capture',{mode='trace', capture_id=capture_id, sample_mode=recorded_mode, duration_s=duration, scheduler_errors=scheduler_errors, performance=perf, started_unix_s=started, hooks=capture_hooks,
        hook_status=capture_hook_status, sample_interval_ms=interval, max_events=capture.limit, max_bytes=capture.max_bytes,native_status=native:status(),native_output=native.output})
end)
-- Compatibility scheduler for UE4SS 3.x / Rebirth builds; only one queued task.
LoopAsync(interval,function()
    if not capture.active then return false end
    if pending then perf.skipped_pending=perf.skipped_pending+1; return false end
    pending=true
    local queued_at=os.clock()
    local token=generation
    local scheduled=on_game(function()
        pending=false
        if not capture.active or token~=generation then return end
        perf.max_queue_clock_s=math.max(perf.max_queue_clock_s,os.clock()-queued_at)
        if os.time()-started >= duration or #capture.lines >= capture.limit or capture.bytes >= capture.max_bytes then
            stop('duration_or_capacity'); return
        end
        sample()
    end)
    if not scheduled then pending=false; scheduler_errors=scheduler_errors+1 end
    return false
end)
log('ready: unified F8 recorder; F6 discovery, F7 hooks, F8 start/stop, F9 marker, F10 export, F11 cycle transition/minimal/empty/full')

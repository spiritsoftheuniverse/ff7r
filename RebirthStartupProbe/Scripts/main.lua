-- RebirthStartupProbe: independent, low-cost UE4SS startup milestone probe.
--
-- Activated automatically when UE4SS loads the mod (enabled.txt); no key bind.
-- It performs only cheap timestamping and a small number of targeted object
-- existence checks on the game thread.  No hooks, no gameplay writes, no broad
-- UObject enumeration, no per-event synchronous console logging.
--
-- Limitations are intentional and recorded in emitted events:
--   * "probe_loaded" is NOT UE4SS initialization beginning.
--   * object existence is NOT proof of subsystem completion or widget visibility.
--   * a stable menu object is NOT proof of input acceptance.
-- The external analyzer combines these observations with ETW and window evidence.

local function log(msg) print('[RebirthStartupProbe] '..tostring(msg)) end

local function dirname(path)
    return (path:gsub('\\','/'):match('^(.*)/[^/]+$'))
end

local function read_file(path)
    local f = io.open(path, 'rb')
    if not f then return nil end
    local s = f:read('*a')
    f:close()
    return s
end

local function write_file(path, text)
    local f = io.open(path, 'wb')
    if not f then return false end
    local ok = f:write(text)
    f:close()
    return ok and true or false
end

-- Find the Scripts directory using the debug info of this chunk.
local script_dir = nil
if debug and debug.getinfo then
    local info = debug.getinfo(1, 'S')
    local src = info and info.source
    if src and src:sub(1,1) == '@' then script_dir = dirname(src:sub(2)) end
end
if not script_dir then
    -- Fallback relative locations used by UE4SS installs.
    for _, d in ipairs({'ue4ss/Mods/RebirthStartupProbe/Scripts', 'Mods/RebirthStartupProbe/Scripts'}) do
        if read_file(d..'/main.lua') then script_dir = d; break end
    end
end
if not script_dir then log('cannot locate Scripts directory'); return end

local config_path = script_dir..'/local_config.lua'
local ok_cfg, cfg = pcall(dofile, config_path)
if not ok_cfg or type(cfg) ~= 'table' or type(cfg.capture_dir) ~= 'string' or cfg.capture_dir == '' then
    log('capture_dir not configured; startup probe idle')
    return
end

-- ---------------------------------------------------------------------------
-- Minimal JSON encoder (no external dependency; only used for tiny records)
-- ---------------------------------------------------------------------------
local function json_string(s)
    s = tostring(s)
    s = s:gsub('[%z\1-\31\\"]', function(c)
        if c == '"' then return '\\"' end
        if c == '\\' then return '\\\\' end
        if c == '\n' then return '\\n' end
        if c == '\r' then return '\\r' end
        if c == '\t' then return '\\t' end
        return string.format('\\u%04x', string.byte(c))
    end)
    return '"'..s..'"'
end

local function json_encode(v)
    local t = type(v)
    if v == nil then return 'null' end
    if t == 'boolean' then return v and 'true' or 'false' end
    if t == 'number' then
        if v ~= v or v == math.huge or v == -math.huge then return 'null' end
        if math.type and math.type(v) == 'integer' then return string.format('%d', v) end
        return string.format('%.6g', v)
    end
    if t == 'string' then return json_string(v) end
    if t == 'table' then
        local n = #v
        local count = 0
        for _ in pairs(v) do count = count + 1 end
        if n > 0 and count == n then
            local parts = {}
            for i = 1, n do parts[i] = json_encode(v[i]) end
            return '['..table.concat(parts, ',')..']'
        end
        local keys = {}
        for k in pairs(v) do keys[#keys+1] = tostring(k) end
        table.sort(keys)
        local parts = {}
        for _, k in ipairs(keys) do
            local val = v[k]
            if val == nil then val = v[tonumber(k)] end
            parts[#parts+1] = json_string(k)..':'..json_encode(val)
        end
        return '{'..table.concat(parts, ',')..'}'
    end
    return 'null'
end

-- ---------------------------------------------------------------------------
-- Shared clock: native QPC writer if available, else coarse fallback
-- ---------------------------------------------------------------------------
local native_dir = dirname(script_dir)..'/Native'
local clock_file = native_dir..'/clock_shared.bin'
local clock_tick = nil
if package and type(package.loadlib) == 'function' then
    local fn, err = package.loadlib(native_dir..'/StartupClock.dll', 'StartupClockTick')
    if fn then clock_tick = fn else log('clock DLL load failed (using fallback timestamps): '..tostring(err)) end
end

local function u32(s, off)
    local b1, b2, b3, b4 = s:byte(off + 1, off + 4)
    if not b1 then return nil end
    return b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
end
local function u64(s, off)
    local lo, hi = u32(s, off), u32(s, off + 4)
    if lo == nil or hi == nil then return nil end
    return hi * 4294967296 + lo
end

local function read_shared_clock()
    local s = read_file(clock_file)
    if not s or #s < 48 then return nil end
    local seq1, qpc, utc_ft, freq = u64(s, 0), u64(s, 8), u64(s, 16), u64(s, 24)
    local magic, version, pid = u32(s, 32), u32(s, 36), u64(s, 40)
    local seq2 = u64(s, 0)
    if seq1 ~= seq2 or (seq1 % 2) ~= 0 then return nil end
    if magic ~= 0x434C4B31 or version ~= 1 then return nil end
    if not qpc or not utc_ft or not freq or qpc <= 0 or utc_ft <= 0 or freq <= 0 then return nil end
    return {qpc=qpc, qpc_freq=freq, utc_ft=utc_ft, pid=pid}
end

local function stamp()
    if clock_tick then
        pcall(clock_tick)
        local c = read_shared_clock()
        if c then
            c.src = 'clock'
            return c
        end
    end
    return {src='fallback', lua_clock_s=os.clock(), unix_s=os.time()}
end

-- ---------------------------------------------------------------------------
-- Paths and bounded in-memory buffers (flushed in batches; milestones immediate)
-- ---------------------------------------------------------------------------
local capture_dir = cfg.capture_dir:gsub('\\','/')
local run_id = tostring(cfg.run_id or 'manual')
local poll_ms = math.max(100, math.min(2000, math.floor(tonumber(cfg.poll_ms) or 500)))
local max_seconds = math.max(30, math.min(3600, math.floor(tonumber(cfg.max_seconds) or 900)))
local auto_stop = cfg.auto_stop ~= false
local stable_polls_required = math.max(2, math.min(40, math.floor(tonumber(cfg.stable_polls) or 8)))
local events_path = capture_dir..'/probe_events.jsonl'
local samples_path = capture_dir..'/probe_samples.jsonl'
local status_path = capture_dir..'/probe_status.json'

local seq = 0
local sample_buffer = {}
local sample_flush_every = 8
local started_lua = os.clock()
local started_unix = os.time()
local state = {polls=0, pending_skips=0, max_queue_ms=0, max_observe_ms=0,
    sum_observe_ms=0, first_dispatch_stamp=nil, queue_samples=0}
local stopped = false

local function emit(kind, data)
    seq = seq + 1
    local c = stamp()
    local ev = {kind=kind, seq=seq, run_id=run_id, pid=c.pid, clock=c, data=data or {}}
    local f = io.open(events_path, 'ab')
    if f then
        f:write(json_encode(ev), '\n')
        f:close()
    end
end

local function flush_samples()
    if #sample_buffer == 0 then return end
    local f = io.open(samples_path, 'ab')
    if f then
        for _, rec in ipairs(sample_buffer) do f:write(json_encode(rec), '\n') end
        f:close()
    end
    sample_buffer = {}
end

local function write_status(extra)
    local c = stamp()
    local st = {
        schema = 1, run_id = run_id, probe_version = 'startup-probe-1',
        pid = c.pid,
        state = extra and extra.state or 'running',
        polls = state.polls,
        pending_skips = state.pending_skips,
        max_queue_delay_ms = state.max_queue_ms,
        max_observe_ms = state.max_observe_ms,
        avg_observe_ms = state.queue_samples > 0 and (state.sum_observe_ms / state.queue_samples) or 0,
        poll_ms = poll_ms,
        menu_ready_auto = extra and extra.menu_ready_auto or false,
        loading_seen = extra and extra.loading_seen or nil,
        loading_cleared = extra and extra.loading_cleared or nil,
        menu_seen = extra and extra.menu_seen or nil,
        stable_polls = extra and extra.stable_polls or 0,
        clock = c,
        updated_unix_s = os.time(),
    }
    local tmp = status_path..'.tmp'
    if write_file(tmp, json_encode(st)) then
        -- Windows C runtime rename does not overwrite an existing destination.
        os.remove(status_path)
        os.rename(tmp, status_path)
    end
end

-- ---------------------------------------------------------------------------
-- Candidate classes (all configurable; absence is reported, never invented)
-- ---------------------------------------------------------------------------
-- 2026-12-30 live calibration: FindFirstOf scans the UObject array, so class
-- names are deduplicated and never-found classes back off exponentially.
local DEFAULT_CLASSES = {
    subsystem = {'EndGameInstance'},
    asset = {'AssetManager'},
    data = {'EndDataObjectChapter', 'EndDataObjectCommonSaveDataConfig'},
    loading = {'Com_Loading'},
    menu = {'MainMenu_Base'},
}
local function merge_classes(defaults, overrides)
    local out = {}
    for k, list in pairs(defaults) do
        local src = (overrides and type(overrides[k]) == 'table') and overrides[k] or list
        local cp = {}
        for i, v in ipairs(src) do if type(v) == 'string' then cp[#cp+1] = v end end
        out[k] = cp
    end
    return out
end
local classes = merge_classes(DEFAULT_CLASSES, cfg.classes)

-- sticky per-class state: {seen=bool, first=stamp, missing=0, checked=false, found=bool}
local observed = {}
for group, list in pairs(classes) do
    observed[group] = {}
    for _, cls in ipairs(list) do
        observed[group][cls] = {seen=false, ever=false, missing=0, attempts=0, misses=0, next_try=0}
    end
end

local progress = {
    game_thread_dispatch = false,
    loading_seen = false,
    loading_cleared = false,
    menu_seen = false,
    menu_stable = 0,
    subsystem_seen = false,
    asset_seen = false,
    data_seen = false,
}

local function safe_find_first_of(cls)
    if type(FindFirstOf) ~= 'function' then return nil, 'api_unavailable' end
    local ok, obj = pcall(FindFirstOf, cls)
    if not ok then return nil, 'error:'..tostring(obj) end
    return obj
end

local function check_group(group)
    local list = classes[group]
    local state_group = observed[group]
    local any_seen_now = false
    local now = os.clock()
    for _, cls in ipairs(list) do
        local st = state_group[cls]
        -- Non-loading classes are sticky: once found they are never queried again.
        -- Loading classes must be re-queried to observe disappearance, but only
        -- those already seen are polled every tick; never-seen classes back off.
        local query = true
        if group ~= 'loading' and st.ever then
            query = false
            any_seen_now = true
        elseif not st.ever and now < (st.next_try or 0) then
            query = false
        end
        if query then
            local obj, err = safe_find_first_of(cls)
            st.attempts = st.attempts + 1
            if obj ~= nil then
                any_seen_now = true
                st.missing = 0
                st.misses = 0
                st.next_try = 0
                if not st.ever then
                    st.ever = true
                    st.first = stamp()
                    emit('object_first_seen', {group=group, class=cls, err=err})
                end
            elseif st.ever and group == 'loading' then
                -- currently absent; loader disappearance logic uses consecutive polls
            else
                st.misses = (st.misses or 0) + 1
                -- Backoff for classes not present yet.  Menu/loading classes are
                -- latency-sensitive (0.25..0.5 s) so auto-stop is not delayed;
                -- speculative data/subsystem/asset classes back off to 8 s.
                local sensitive = (group == 'menu' or group == 'loading')
                local base = sensitive and 0.25 or 0.5
                local cap = sensitive and 0.5 or 8
                local delay = math.min(cap, base * (2 ^ math.min(4, st.misses - 1)))
                st.next_try = now + delay
                if err and err ~= 'api_unavailable' and not st.err_logged then
                    st.err_logged = true
                    emit('object_query_error', {group=group, class=cls, error=err})
                end
            end
        end
    end
    return any_seen_now
end

local function first_seen(group)
    for _, cls in ipairs(classes[group]) do
        if observed[group][cls].ever then return cls end
    end
    return nil
end

local function post_dispatch_once()
    if progress.game_thread_dispatch then return end
    progress.game_thread_dispatch = true
    -- This runs inside an ExecuteInGameThread callback, so the engine is ticking
    -- and UE4SS's own initialization/mod startup has already reached dispatch.
    emit('game_thread_dispatch', {})
end

local function poll_once(queued_qpc_ms)
    if stopped then return end
    local t0 = os.clock()
    state.polls = state.polls + 1
    post_dispatch_once()
    local now = stamp()

    local subsystem_now = check_group('subsystem')
    if subsystem_now and not progress.subsystem_seen then
        progress.subsystem_seen = true
        emit('milestone_candidate', {milestone='S06', basis='object_first_seen', cls=first_seen('subsystem'),
             confidence='inferred', note='game-specific subsystem object exists; initialization completion not proven'})
    end
    local asset_now = check_group('asset')
    if asset_now and not progress.asset_seen then
        progress.asset_seen = true
        emit('milestone_candidate', {milestone='S07', basis='object_first_seen', cls=first_seen('asset'),
             confidence='inferred', note='asset manager object exists; registry initialization completion not proven'})
    end
    local data_now = check_group('data')
    if data_now and not progress.data_seen then
        progress.data_seen = true
        emit('milestone_candidate', {milestone='S08', basis='object_first_seen', cls=first_seen('data'),
             confidence='inferred', note='one data object class observed; resident data loading start not proven'})
    end

    local loading_now = check_group('loading')
    local loading_ever = first_seen('loading') ~= nil
    if loading_now and not progress.loading_seen then
        progress.loading_seen = true
        emit('milestone_candidate', {milestone='S11', basis='object_first_seen', cls=first_seen('loading'),
             confidence='inferred', note='loading widget object exists; loaded-data check start not proven'})
        if progress.loading_cleared then
            -- A new loading widget appeared after an earlier one vanished; do not
            -- fabricate S12 again silently.
            emit('loading_reappeared', {cls=first_seen('loading')})
        end
        progress.loading_cleared = false
    elseif not loading_now and progress.loading_seen and not progress.loading_cleared then
        -- Require two consecutive absent observations before declaring the widget gone.
        progress.loading_missing = (progress.loading_missing or 0) + 1
        if progress.loading_missing >= 2 then
            progress.loading_cleared = true
            progress.loading_missing = 0
            emit('milestone_candidate', {milestone='S12', basis='object_disappeared', cls=first_seen('loading'),
                 confidence='inferred', note='loading widget absent for two consecutive polls; check completion not proven'})
        end
    else
        if loading_now then progress.loading_missing = 0 end
    end

    local menu_now = check_group('menu')
    if menu_now and not progress.menu_seen then
        progress.menu_seen = true
        emit('milestone_candidate', {milestone='S13', basis='object_first_seen', cls=first_seen('menu'),
             confidence='inferred', note='menu object exists; construction start not proven'})
    end
    -- Capture-stop heuristic: a menu object that stays present for the required
    -- polls.  Loading widgets often remain as hidden objects, so they are NOT
    -- required to disappear; visibility/input are never claimed from this alone.
    if progress.menu_seen and menu_now then
        progress.menu_stable = progress.menu_stable + 1
    end
    local menu_ready_auto = progress.menu_seen and progress.menu_stable >= stable_polls_required

    -- lightweight sample (buffered, flushed in small batches, bounded)
    local s = stamp()
    local rec = {t = s, poll = state.polls, seq = seq,
        flags = {subsystem=progress.subsystem_seen, asset=progress.asset_seen,
                 data=progress.data_seen, loading=loading_now,
                 menu=progress.menu_seen, menu_stable=progress.menu_stable,
                 loading_cleared=progress.loading_cleared},
        clock_fallback = s.src ~= 'clock'}
    sample_buffer[#sample_buffer+1] = rec
    if #sample_buffer >= sample_flush_every then flush_samples() end

    local elapsed_ms = (os.clock() - t0) * 1000
    if elapsed_ms < 0 then elapsed_ms = 0 end
    state.sum_observe_ms = state.sum_observe_ms + elapsed_ms
    state.queue_samples = state.queue_samples + 1
    if elapsed_ms > state.max_observe_ms then state.max_observe_ms = elapsed_ms end
    if queued_qpc_ms and queued_qpc_ms > state.max_queue_ms then state.max_queue_ms = queued_qpc_ms end

    if menu_ready_auto and auto_stop then
        stopped = true
        emit('menu_object_stable', {polls=progress.menu_stable, cls=first_seen('menu'),
            loading_object_still_present=loading_now,
            note='menu object present for required polls; visibility/input NOT proven'})
        flush_samples()
        write_status({state='menu_ready', menu_ready_auto=true, loading_seen=progress.loading_seen,
            loading_cleared=progress.loading_cleared, menu_seen=progress.menu_seen, stable_polls=progress.menu_stable})
        log('menu object stable; stopping observation (visibility not proven)')
        return
    end
    if os.time() - started_unix >= max_seconds or os.clock() - started_lua >= max_seconds then
        stopped = true
        emit('probe_timeout', {seconds=os.time() - started_unix})
        flush_samples()
        write_status({state='timeout', menu_ready_auto=false, loading_seen=progress.loading_seen,
            loading_cleared=progress.loading_cleared, menu_seen=progress.menu_seen, stable_polls=progress.menu_stable})
        log('probe timeout')
        return
    end
    if state.polls % 4 == 0 then
        write_status({state='running', menu_ready_auto=false, loading_seen=progress.loading_seen,
            loading_cleared=progress.loading_cleared, menu_seen=progress.menu_seen, stable_polls=progress.menu_stable})
    end
end

-- ---------------------------------------------------------------------------
-- Startup: record load/init events immediately, then schedule polling.
-- ---------------------------------------------------------------------------
emit('probe_loaded', {poll_ms=poll_ms, auto_stop=auto_stop, max_seconds=max_seconds,
    clock_available=clock_tick ~= nil, classes=classes})
write_status({state='initializing'})
flush_samples()

if type(ExecuteInGameThread) ~= 'function' or type(LoopAsync) ~= 'function' then
    emit('probe_unavailable', {reason='required UE4SS API missing'})
    log('required UE4SS API missing; probe inactive')
    return
end

emit('probe_initialized', {note='probe setup complete; this is NOT UE4SS initialization completion'})

local pending = false
LoopAsync(poll_ms, function()
    if stopped then return false end
    if pending then
        state.pending_skips = state.pending_skips + 1
        return false
    end
    pending = true
    local queued = stamp()
    local queued_wall = os.clock()
    local scheduled = pcall(ExecuteInGameThread, function()
        pending = false
        local delay_ms = (os.clock() - queued_wall) * 1000
        if delay_ms < 0 then delay_ms = 0 end
        if delay_ms > state.max_queue_ms then state.max_queue_ms = delay_ms end
        local ok, err = pcall(poll_once, delay_ms)
        if not ok then
            stopped = true
            emit('probe_error', {error=tostring(err)})
            flush_samples()
            write_status({state='error'})
            log('poll error: '..tostring(err))
        end
    end)
    if not scheduled then
        pending = false
        state.pending_skips = state.pending_skips + 1
    end
    return false
end)

log('startup probe active (capture='..capture_dir..', poll='..poll_ms..'ms)')

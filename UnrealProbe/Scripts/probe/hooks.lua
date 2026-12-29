local R = require('probe.reflection')
local M = {}
local array = require('probe.json').array
function M.new(emit, max_hooks, max_args, accepting)
    local self = {ids={}, emit=emit, status=array()}
    local function snapshot(path, phase, context, ...)
        if not accepting() then return end
        -- Callbacks never return any value to UE4SS. Do not keep parameter wrappers.
        local args = array()
        for i=1, math.min(select('#', ...), max_args) do
            local p = select(i, ...)
            local v = R.safe(function() return p:get() end)
            args[#args+1] = {index=i, value=R.scalar(v), lua_type=type(v)}
        end
        local obj = R.safe(function() return context:get() end)
        emit('hook', {path=path, phase=phase, context=R.name(obj), args=args,
            arg_count=select('#', ...)})
    end
    function self:install(paths)
        self.status=array()
        local count = 0
        for _ in pairs(self.ids) do count = count+1 end
        for _, path in ipairs(paths) do
            if count >= max_hooks then break end
            if not self.ids[path] and type(path)=='string' and path:match('^/[^%s]+:[^%s]+$') then
                local function callback(phase)
                    return function(...)
                        local ok, err = pcall(snapshot, path, phase, ...)
                        if not ok and accepting() then
                            pcall(emit, 'hook_error', {path=path, phase=phase, error=R.text(tostring(err))})
                        end
                    end
                end
                -- Native vs script is determined by UE4SS, not just the path.
                local loaded = R.safe(StaticFindObject, path)
                local full = R.name(loaded)
                local ok, pre, post
                if full and full:match('^Function ') then
                    ok, pre, post = pcall(RegisterHook, path, callback('first'), callback('native_post'))
                else
                    ok, pre = false, 'not a loaded UFunction'
                end
                if ok and type(pre)=='number' and type(post)=='number' then
                    self.ids[path]={pre,post}; count=count+1
                    self.status[#self.status+1]={path=path, status='attached'}
                    print('[UnrealProbe] attached '..path)
                else
                    self.status[#self.status+1]={path=path, status='unavailable', error=R.text(tostring(pre))}
                    print('[UnrealProbe] unavailable '..path..': '..tostring(pre))
                end
            end
        end
        return count
    end
    function self:remove()
        for path, ids in pairs(self.ids) do
            local ok, err = pcall(UnregisterHook, path, ids[1], ids[2])
            if ok then self.ids[path]=nil
            else print('[UnrealProbe] unhook failed '..path..': '..tostring(err)) end
        end
    end
    function self:list()
        local list=array()
        for path in pairs(self.ids) do list[#list+1]=path end
        table.sort(list)
        return list
    end
    return self
end
return M

-- Optional in-process native recorder. No external controller or experiment writes.
local M = {}
local function read(path)
    local f = io.open(path, 'rb')
    if not f then return nil end
    local s = f:read('*a'); f:close(); return s
end
function M.new(config)
    local self = {state='disabled'}
    local root = config.native_root
    function self:status()
        if not root or not self.requested then return self.state end
        return read(root..'/unified.status.txt') or self.state
    end
    function self:start(id)
        if not root then return self.state end
        if not package or type(package.loadlib) ~= 'function' then
            self.state='loadlib_unavailable'; return self.state
        end
        if self:status()=='exporting' then return 'busy' end
        self.requested=false
        self.output=nil; self.clock=nil
        local dll=root..'/UnrealProbeNativeTracer.dll'
        local start, err=package.loadlib(dll,'UnrealProbeRecordingStart')
        if not start then self.state='load_failed: '..tostring(err); return self.state end
        local stop, why=package.loadlib(dll,'UnrealProbeRecordingStop')
        if not stop then self.state='load_failed: '..tostring(why); return self.state end
        local template=read(root..'/unified.template.txt')
        if not template then self.state='template_missing'; return self.state end
        self.output=config.capture_dir..'/native_'..id..'.jsonl'
        self.clock=config.capture_dir..'/clock_'..id..'.bin'
        local f=io.open(root..'/unified.request.txt','wb')
        if not f then self.state='request_failed'; return self.state end
        local wrote=f:write(template,'\noutput=',self.output,'\nclock_path=',self.clock,'\n')
        local closed=f:close()
        if not wrote or not closed then self.state='request_failed'; return self.state end
        os.remove(root..'/unified.status.txt')
        self.requested=true
        self.state='start_failed'
        local ok, message=pcall(start)
        if not ok then self.state='start_failed: '..tostring(message); return self.state end
        self.state=self:status()
        if self.state=='recording' then self.stop_fn=stop end
        return self.state
    end
    function self:stop()
        if self.stop_fn then
            local stop=self.stop_fn; self.stop_fn=nil
            local ok, message=pcall(stop)
            if not ok then self.state='stop_failed: '..tostring(message); return self.state end
            self.state=self:status()
        end
        return self.state
    end
    return self
end
return M

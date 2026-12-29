local json = require('probe.json')
local M = {}
function M.new(limit, max_bytes, max_event_bytes)
    local r = {limit=limit, max_bytes=max_bytes, max_event_bytes=max_event_bytes,
        lines={}, bytes=0, dropped=0, seq=0, active=false}
    function r:reset()
        self.lines, self.bytes, self.dropped, self.seq = {}, 0, 0, 0
        self.started = os.time()
        self.active = true
    end
    function r:add(kind, data)
        if not self.active then return false end
        self.seq = self.seq + 1
        if #self.lines >= self.limit or self.bytes >= self.max_bytes then
            self.dropped = self.dropped + 1
            return false
        end
        local ok, line = pcall(json.encode, {seq=self.seq, kind=kind,
            unix_s=os.time(), lua_clock_s=os.clock(), data=data})
        if not ok or #line > self.max_event_bytes or self.bytes + #line + 1 > self.max_bytes then
            self.dropped = self.dropped + 1
            return false
        end
        self.lines[#self.lines+1] = line
        self.bytes = self.bytes + #line + 1
        return true
    end
    function r:export(path, meta)
        local f, err = io.open(path, 'wb')
        if not f then return nil, err end
        local ok, why = pcall(function()
            assert(f:write(json.encode({kind='header', schema=1, data=meta}), '\n'))
            for _, line in ipairs(self.lines) do assert(f:write(line, '\n')) end
            assert(f:write(json.encode({kind='footer', data={retained=#self.lines,
                dropped=self.dropped, attempted=self.seq, bytes=self.bytes}}), '\n'))
        end)
        local closed, closeerr = f:close()
        if not ok or not closed then return nil, why or closeerr end
        return true
    end
    return r
end
return M

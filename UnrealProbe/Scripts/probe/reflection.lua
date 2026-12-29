local M = {}
local array = require('probe.json').array
function M.safe(fn, ...)
    local ok, value = pcall(fn, ...)
    if ok then return value end
end
function M.valid(o)
    return o ~= nil and M.safe(function() return o:IsValid() end) == true
end
function M.text(s)
    if type(s) ~= 'string' then return nil end
    -- Keep valid UTF-8 when truncating; replace invalid byte strings rather than
    -- produce invalid JSONL. UE4SS names are normally UTF-8.
    if not utf8.len(s) then return '[invalid UTF-8]' end
    if #s > 512 then
        local n = 512
        while n > 0 and not utf8.len(s:sub(1,n)) do n = n-1 end
        return s:sub(1,n)
    end
    return s
end
function M.name(o)
    if not M.valid(o) then return nil end
    return M.text(M.safe(function() return o:GetFullName() end))
end
function M.field(o, k)
    if o == nil then return nil end
    return M.safe(function() return o[k] end)
end
function M.scalar(v)
    local t = type(v)
    if t == 'boolean' or t == 'number' then return v end
    if t == 'string' then return M.text(v) end
    if t == 'userdata' or t == 'table' then return M.name(v) end
end
function M.read(o, path)
    for _, k in ipairs(path) do
        o = M.field(o, k)
        if o == nil then return nil end
    end
    return M.scalar(o)
end
function M.matches(s, terms)
    if not s then return false end
    s = s:lower()
    for _, term in ipairs(terms) do
        if s:find(term:lower(), 1, true) then return true end
    end
    return false
end
function M.discover(profile, limits, emit)
    local seen, classes, objects, inspected = {}, 0, 0, 0
    local function describe(c)
        local name = M.name(c)
        if not name or seen[name] or classes >= limits.classes then return end
        seen[name] = true
        classes = classes + 1
        local row = {name=name, super=M.name(M.safe(function() return c:GetSuperStruct() end)),
            properties=array(), functions=array()}
        local p_ok = pcall(function()
            c:ForEachProperty(function(p)
                local n = M.text(M.safe(function() return p:GetFName():ToString() end))
                if n then row.properties[#row.properties+1] = {name=n,
                    full_name=M.text(M.safe(function() return p:GetFullName() end))} end
                return #row.properties >= limits.members
            end)
        end)
        local f_ok = pcall(function()
            c:ForEachFunction(function(f)
                local n = M.name(f)
                if n then row.functions[#row.functions+1] = n end
                return #row.functions >= limits.members
            end)
        end)
        row.properties_available, row.functions_available = p_ok, f_ok
        emit('class', row)
    end
    ForEachUObject(function(o)
        if objects >= limits.objects and classes >= limits.classes then return end
        if inspected >= limits.inspect then return end
        inspected = inspected + 1
        local n = M.name(o)
        if not n or not M.matches(n, profile.discovery_terms) then return end
        local isclass = M.safe(function() return o:IsClass() end)
        if isclass then describe(o); return end
        local c = M.safe(function() return o:GetClass() end)
        if classes < limits.classes then describe(c) end
        if objects < limits.objects then
            objects = objects + 1
            emit('object', {name=n, class=M.name(c)})
        end
    end)
    emit('discovery_summary', {inspected=inspected, classes=classes, objects=objects,
        inspection_limit_reached=inspected >= limits.inspect, class_limit=limits.classes,
        object_limit=limits.objects, member_limit=limits.members})
end
return M

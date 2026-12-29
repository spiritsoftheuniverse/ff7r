local M = {}
local array_tag = {}
function M.array(t) return setmetatable(t or {}, array_tag) end
local function quote(s)
    return '"' .. s:gsub('[%z\1-\31\\"]', function(c)
        if c == '"' then return '\\"' end
        if c == '\\' then return '\\\\' end
        return string.format('\\u%04x', string.byte(c))
    end) .. '"'
end
local function encode(v)
    local t = type(v)
    if t == 'nil' then return 'null' end
    if t == 'boolean' then return tostring(v) end
    if t == 'number' then
        if v ~= v or v == math.huge or v == -math.huge then return 'null' end
        return tostring(v)
    end
    if t == 'string' then return quote(v) end
    assert(t == 'table', 'non-serializable value: ' .. t)
    local out = {}
    if #v > 0 or getmetatable(v) == array_tag then
        for i = 1, #v do out[i] = encode(v[i]) end
        return '[' .. table.concat(out, ',') .. ']'
    end
    for k, x in pairs(v) do
        assert(type(k) == 'string', 'invalid JSON key')
        out[#out+1] = quote(k) .. ':' .. encode(x)
    end
    table.sort(out)
    return '{' .. table.concat(out, ',') .. '}'
end
M.encode = encode
return M

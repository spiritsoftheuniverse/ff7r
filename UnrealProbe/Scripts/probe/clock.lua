-- Reads the native tracer's 64-byte seqlock shared clock file.
-- Both native events and UnrealProbe markers then carry the same QPC timebase
-- instead of relying on one-second os.time() resolution.
local M = {}

local function u32(s, off)
    local b1, b2, b3, b4 = s:byte(off + 1, off + 4)
    return b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
end

local function u64(s, off)
    local lo = u32(s, off)
    local hi = u32(s, off + 4)
    return hi * 4294967296 + lo
end

local function parse(data)
    if type(data) ~= 'string' or #data < 64 then return nil end
    local seq1 = u64(data, 0)
    local qpc = u64(data, 8)
    local utc_ft = u64(data, 16)
    local qpc_freq = u64(data, 24)
    local magic = u32(data, 32)
    local version = u32(data, 36)
    local pid = u64(data, 40)
    local seq2 = u64(data, 0)
    if seq1 ~= seq2 or (seq1 % 2) ~= 0 then return nil end
    if magic ~= 0x434C4B31 or version ~= 1 then return nil end
    if qpc <= 0 or utc_ft <= 0 or qpc_freq <= 0 or pid <= 0 then return nil end
    return {seq=seq1, qpc=qpc, utc_ft=utc_ft, qpc_freq=qpc_freq, pid=pid}
end

function M.read(path)
    for _ = 1, 3 do
        local f = io.open(path, 'rb')
        if not f then return nil end
        local data = f:read(64)
        f:close()
        local v = parse(data)
        if v then return v end
    end
    return nil
end

return M

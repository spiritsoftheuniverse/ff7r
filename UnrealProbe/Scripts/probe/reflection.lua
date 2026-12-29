local M = {}
local array = require('probe.json').array
function M.safe(fn, ...)
    local ok, value = pcall(fn, ...)
    if ok then return value end
end
function M.valid(o)
    return o ~= nil and o ~= false and M.safe(function() return o:IsValid() end) == true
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
-- Resolve once, outside all native enumeration callbacks. Prefer the known
-- controller's camera property; base-class lookup is a documented fallback.
function M.resolve(profile)
    local results, found = {}, {}
    local function find(class, fallback)
        if found[class] == nil then
            local obj = M.safe(FindFirstOf, class)
            if not M.valid(obj) and fallback then obj = M.safe(FindFirstOf, fallback) end
            found[class] = M.valid(obj) and obj or false
        end
        return found[class]
    end
    for _,spec in ipairs(profile.samples) do
        local obj, method
        if spec.via then
            obj = M.field(find(spec.via.class, spec.via.fallback), spec.via.field)
            if M.valid(obj) then method = spec.via.class..'.'..spec.via.field end
        end
        if not method then
            obj = find(spec.class, spec.fallback)
            method = 'FindFirstOf'
        end
        results[#results+1] = {spec=spec,obj=obj,name=M.name(obj),method=method}
    end
    return results
end

local function method(o, key)
    local f = M.field(o,key)
    if type(f) == 'function' then return f end
end
local function enumerate(c, key, limit, convert)
    local out, calls = array(), 0
    local f = method(c,key)
    if not f then return out,false,'method unavailable',false end
    -- Direct pcall, never under ForEachUObject or another native iterator.
    local ok, err = pcall(f,c,function(item)
        calls=calls+1
        local success, value = pcall(convert,item)
        if success and value then out[#out+1]=value end
        return calls >= limit
    end)
    return out,ok,not ok and M.text(tostring(err)) or nil,calls>=limit
end
function M.discover(profile, limits, emit)
    local seen, classes, objects, candidates = {},0,0,{}
    local function describe(c)
        local name=M.name(c)
        if not name then return nil end
        local parent=M.safe(function() return c:GetSuperStruct() end)
        if seen[name] then return parent,seen[name] end
        if classes>=limits.classes then return parent end
        classes=classes+1
        local props,pok,perr,pcap=enumerate(c,'ForEachProperty',limits.members,function(p)
            local n=M.text(M.safe(function() return p:GetFName():ToString() end))
            local full=M.text(M.safe(function() return p:GetFullName() end))
            if n then return {name=n,full_name=full} end
        end)
        local funcs,fok,ferr,fcap=enumerate(c,'ForEachFunction',limits.members,M.name)
        seen[name]=props
        emit('class',{name=name,super=M.name(parent),properties=props,functions=funcs,
            properties_available=pok,functions_available=fok,property_error=perr,function_error=ferr,
            properties_capped=pcap,functions_capped=fcap})
        return parent,props
    end
    for _,entry in ipairs(M.resolve(profile)) do
        local spec,obj=entry.spec,entry.obj
        if entry.name then objects=objects+1 end
        local c=M.valid(obj) and M.safe(function() return obj:GetClass() end) or nil
        emit('object',{name=entry.name,requested_class=spec.class,class=M.name(c),resolution=entry.method})
        local selected, names={},{}
        local root_class=c
        local lineage={}
        local depth=0
        while M.valid(c) and depth<12 and classes<limits.classes do
            local cn=M.name(c)
            if not cn or lineage[cn] then break end
            lineage[cn]=true; depth=depth+1
            -- If the wrapper lacks methods, try the same exact reflected type
            -- through StaticFindObject, which auto-constructs UClass wrappers.
            if not method(c,'ForEachProperty') or not method(c,'GetSuperStruct') then
                local path=cn:match('^%S+ (.+)$')
                local rebound=path and M.safe(StaticFindObject,path)
                if M.name(rebound)==cn and method(rebound,'ForEachProperty') then c=rebound end
            end
            local parent,props=describe(c)
            for _,prop in ipairs(props or {}) do
                if #selected<8 and not names[prop.name] and M.matches(prop.name,profile.interpolation_terms or {}) then
                    -- Only primitive values from actual enumerated properties;
                    -- never invoke a UFunction or retain an engine wrapper.
                    local v=M.field(obj,prop.name)
                    if type(v)=='number' or type(v)=='boolean' then
                        selected[#selected+1]={prop.name}; names[prop.name]=true
                        emit('interpolation_candidate',{requested_class=spec.class,owner=cn,name=prop.name,value=v})
                    end
                end
            end
            c=parent
        end
        candidates[spec.class]=selected
        -- Named fallback is also useful when member enumeration is unavailable.
        -- Probe only profile paths; this is not a claim of complete enumeration.
        local reflected=M.valid(root_class) and M.safe(function() return root_class:Reflection() end)
        local checked={}
        for _,path in ipairs(spec.paths) do
            if reflected and not checked[path[1]] then
                checked[path[1]]=true
                local p=M.safe(function() return reflected:GetProperty(path[1]) end)
                local n=M.valid(p) and M.text(M.safe(function() return p:GetFName():ToString() end)) or nil
                emit('property_probe',{requested_class=spec.class,name=path[1],confirmed=n==path[1]})
            end
            local v=M.read(obj,path)
            emit('field_probe',{requested_class=spec.class,path=table.concat(path,'.'),readable=v~=nil,value=v})
        end
    end
    for _,path in ipairs(profile.hooks or {}) do
        local n=M.name(M.safe(StaticFindObject,path))
        emit('function_probe',{path=path,loaded=n~=nil and n:match('^Function ')~=nil,full_name=n})
    end
    emit('discovery_summary',{strategy='targeted_class_chain',inspected=objects,classes=classes,objects=objects,
        class_limit=limits.classes,member_limit=limits.members})
    return candidates
end
return M

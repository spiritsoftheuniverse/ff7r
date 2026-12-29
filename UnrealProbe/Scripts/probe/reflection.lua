local M = {}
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

-- UE4SS c0a8d4c native member iterators can fail inside their callbacks.
-- Discovery deliberately uses zero native member/global iteration, even as fallback.
local function raw_read(o,path)
    for _,k in ipairs(path) do
        o=M.field(o,k)
        if o==nil then return nil end
    end
    return o
end
local function class_name(o)
    return M.name(M.safe(function() return o:GetClass() end))
end
local function short_class(o)
    local n=class_name(o)
    return n and n:match('([%w_]+)$')
end
local function load_plan(path,emit)
    local rows={}
    if not path then return rows end
    local f,err=io.open(path,'r')
    if not f then emit('sdk_plan',{status='unavailable',error=M.text(err)}); return rows end
    local data=f:read(65537) or ''; f:close()
    if #data>65536 then emit('sdk_plan',{status='too_large'}); return rows end
    for line in data:gmatch('[^\r\n]+') do
        if #rows>=128 then break end
        local kind,role,cls,value=line:match('^([^\t]+)\t([^\t]+)\t([^\t]+)\t([^\t]+)$')
        if (kind=='field' or kind=='object') and cls:match('^[%w_]+$') and #value<=512 then
            if kind=='object' or value:match('^[%a_][%w_]*$') then
                rows[#rows+1]={kind=kind,role=role,class=cls,value=value}
            end
        end
    end
    emit('sdk_plan',{status='loaded',rows=#rows})
    return rows
end
function M.discover(profile, limits, emit, plan_path)
    local roots,objects,seen={},0,{}
    local function describe(role,obj,resolution,requested)
        local name=M.name(obj)
        if not name then
            emit('object',{role=role,requested_class=requested,resolution=resolution,found=false}); return
        end
        roots[role]=roots[role] or {}
        for _,entry in ipairs(roots[role]) do if entry.name==name then return end end
        if objects>=limits.objects then return end
        objects=objects+1
        roots[role][#roots[role]+1]={obj=obj,name=name,class=short_class(obj)}
        emit('object',{role=role,name=name,requested_class=requested,class=class_name(obj),resolution=resolution,found=true})
        return obj
    end
    local function probe(role,obj,paths,source,requested)
        for _,path in ipairs(paths) do
            local v=M.read(obj,path)
            emit('field_probe',{role=role,object=M.name(obj),requested_class=requested,path=table.concat(path,'.'),readable=v~=nil,value=v,source=source})
        end
    end
    local manager
    for _,entry in ipairs(M.resolve(profile)) do
        local role=entry.spec.role or entry.spec.class
        describe(role,entry.obj,entry.method,entry.spec.class)
        probe(role,entry.obj,entry.spec.paths,'profile',entry.spec.class)
        if role=='manager' then manager=entry.obj end
    end
    local camera=profile.camera_discovery
    local plan=load_plan(plan_path,emit)
    if camera then
        local target=raw_read(manager,{'ViewTarget','Target'})
        local expected=camera.actor_path
        local function exact(obj,path)
            local n=M.name(obj)
            return n and n:match('^%S+ (.+)$')==path
        end
        local method='ViewTarget.Target'
        if not exact(target,expected) then
            target=M.safe(StaticFindObject,expected); method='StaticFindObject exact persistent actor'
        end
        if not exact(target,expected) then target=nil end
        if describe('camera_actor',target,method,'CameraActor') then
            probe('camera_actor',target,camera.actor_fields,'profile','CameraActor')
            for _,link in ipairs(camera.component_links) do
                local component=M.field(target,link)
                emit('link_probe',{role='camera_actor',object=M.name(target),path=link,target=M.name(component)})
                describe('camera_component',component,'camera_actor.'..link)
            end
            -- Only exact paths beneath this confirmed actor; never scan/load assets.
            for _,row in ipairs(plan) do
                if row.kind=='object' and row.role=='camera_component' and
                    row.value:sub(1,#expected+1)==expected..'.' then
                    local obj=M.safe(StaticFindObject,row.value)
                    if exact(obj,row.value) and short_class(obj)==row.class then
                        describe('camera_component',obj,'SDK object dump exact path')
                    else emit('link_probe',{role='camera_actor',path=row.value,source='sdk',found=false}) end
                end
            end
            for _,entry in ipairs(roots.camera_component or {}) do
                probe('camera_component',entry.obj,camera.component_fields,'profile',entry.class)
            end
        end
    end
    local sdk_reads=0
    for _,row in ipairs(plan) do
        if row.kind=='field' then
            for _,entry in ipairs(roots[row.role] or {}) do
                local key=entry.name..':'..row.value
                if entry.class==row.class and not seen[key] and sdk_reads<96 then
                    sdk_reads=sdk_reads+1
                    seen[key]=true
                    probe(row.role,entry.obj,{{row.value}},'sdk',entry.class)
                end
            end
        end
    end
    for _,path in ipairs(profile.hooks or {}) do
        local n=M.name(M.safe(StaticFindObject,path))
        emit('function_probe',{path=path,loaded=n~=nil and n:match('^Function ')~=nil,full_name=n})
    end
    emit('discovery_summary',{strategy='named_fields_offline_sdk',inspected=objects,classes=0,objects=objects,
        object_limit=limits.objects,native_member_iteration=false,plan_rows=#plan})
    -- Do not add SDK candidates to the 16 ms recorder automatically.
    return {}
end
return M

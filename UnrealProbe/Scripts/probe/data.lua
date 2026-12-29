-- F6-only, read-only access to exact loaded objects and SDK-typed fields.
-- The generic DataTable wildcard row thunk is intentionally never invoked.
local R = require('probe.reflection')
local array = require('probe.json').array
local M = {}
local targets = {
    FEndDataTablePartyEntry={'NoCameraInterpolationChangeLeader'},
    FEndCameraOverrideParam={'bOverrideFollowSpeed','OverrideFollowSpeed'},
    FEndDataTableCommonSaveDataConfig={'CameraLeapTime','CameraMoveFollow','CameraAttackFollow','CameraLengthBattle'},
    FEndDataTableCameraSetting={'BlendInTime','BlendInType','BlendOutTime','BlendOutType','SpaceOffsetRunSpeed','SpaceOffsetDashSpeed'},
    FEndDataTableCameraModule={'BlendInTime','BlendInType','BlendOutTime','BlendOutType','ParamFlag0'},
}
local function primitive(v)
    if type(v)=='number' or type(v)=='boolean' then return v end
end
local function namestr(v)
    if type(v)=='string' then return R.text(v) end
    return R.text(R.safe(function() return v:ToString() end))
end
local function load(path)
    if not path then return {},'not_configured' end
    local f=io.open(path,'r')
    if not f then return {},'unavailable' end
    local data=f:read(65537) or ''; f:close()
    if #data>65536 then return {},'too_large' end
    local rows={}
    for line in data:gmatch('[^\r\n]+') do
        local kind,cls,value,target=line:match('^(data_%w+)\t([%w_]+)\t([^\t]+)\t([^\t]+)$')
        if kind and #value<=512 then
            rows[#rows+1]={kind=kind,cls=cls,value=value,target=target}
            if #rows>=128 then break end
        end
    end
    return rows,'loaded'
end
local function exact(row)
    if not row.value:match('^/Game/') and not row.value:match('^/Engine/') then return end
    if row.value:find('Default__',1,true) then return end
    local obj=R.safe(StaticFindObject,row.value)
    if R.name(obj)==row.cls..' '..row.value then return obj end
end
local function reach(obj,path)
    if not path:match('^[%a_][%w_.]*$') or path:find('..',1,true) then return end
    local depth=0
    for key in path:gmatch('[^.]+') do
        depth=depth+1
        if depth>4 or not key:match('^[%a_][%w_]*$') then return end
        obj=R.field(obj,key)
        if obj==nil then return end
    end
    return obj
end
local function values(obj,target)
    local out={}
    for _,field in ipairs(targets[target] or {}) do
        local v=primitive(R.field(obj,field))
        if v~=nil then out[field]=v end
    end
    return out
end
function M.discover(plan,emit)
    local rows,status=load(plan)
    local objects,records,probes=0,0,0
    local schema,seen={},{}
    local api=false
    for _,r in ipairs(rows) do
        if r.kind=='data_api' and r.cls=='DataTableFunctionLibrary' and r.value=='GetDataTableRowNames' then api=true end
        if targets[r.target] and (r.kind=='data_struct' or r.kind=='data_array' or r.kind=='data_scalar' or r.kind=='data_map') then
            schema[r.cls]=schema[r.cls] or {}
            schema[r.cls][#schema[r.cls]+1]=r
        end
    end
    local function record(obj,path,target,v,index)
        if records>=192 then return end
        records=records+1
        emit('data_value',{object=obj,path=path,struct=target,index=index,values=v,readable=next(v)~=nil})
    end
    for _,row in ipairs(rows) do
        if (row.kind=='data_object' or row.kind=='data_table') and objects<48 and not seen[row.value] then
            seen[row.value]=true; objects=objects+1
            local obj=exact(row)
            local name=R.name(obj)
            emit('data_object',{path=row.value,class=row.cls,found=name~=nil,name=name})
            if name and row.kind=='data_object' then
                for _,r in ipairs(schema[row.cls] or {}) do
                    if records>=192 or probes>=96 then break end
                    probes=probes+1
                    local v
                    if r.kind~='data_map' then v=reach(obj,r.value) end
                    if r.kind=='data_map' then
                        emit('data_map',{object=name,path=r.value,struct=r.target,status='unsupported_map_binding'})
                    elseif r.kind=='data_scalar' then
                        local out={}
                        for _,field in ipairs(targets[r.target]) do
                            if r.value==field then out[field]=primitive(v) end
                        end
                        record(name,r.value,r.target,out)
                    elseif r.kind=='data_struct' then
                        record(name,r.value,r.target,values(v,r.target))
                    else
                        -- Index only inside verified live bounds. UE4SS indexing
                        -- beyond Num may grow the array, even on some read paths.
                        local n=R.safe(function() return v:GetArrayNum() end)
                        local valid=type(n)=='number' and n>=0 and n%1==0
                        emit('data_array',{object=name,path=r.value,struct=r.target,count=valid and n or nil,readable=valid})
                        if valid then
                            for i=1,math.min(n,16,192-records) do
                                record(name,r.value,r.target,values(R.field(v,i),r.target),i)
                            end
                        end
                    end
                end
            elseif name and row.kind=='data_table' then
                local structure=R.name(R.field(obj,'RowStruct'))
                local info={object=name,row_struct=structure,row_names=array(),status='row_struct_unavailable'}
                local short=structure and structure:match('([%w_]+)$')
                if short and targets['F'..short] then
                    info.status='row_values_not_supported'
                    -- Only the ordinary typed row-name helper, not the wildcard
                    -- GetDataTableRowFromName thunk. Output is a local Lua table.
                    if api then
                        local fn=R.safe(StaticFindObject,'/Script/Engine.DataTableFunctionLibrary:GetDataTableRowNames')
                        local lib=R.safe(StaticFindObject,'/Script/Engine.Default__DataTableFunctionLibrary')
                        if R.name(fn)=='Function /Script/Engine.DataTableFunctionLibrary:GetDataTableRowNames'
                            and R.name(lib)=='DataTableFunctionLibrary /Script/Engine.Default__DataTableFunctionLibrary' then
                            local out={}
                            local ok=pcall(function() lib:GetDataTableRowNames(obj,out) end)
                            if ok then
                                info.row_count=#out
                                for i=1,math.min(#out,128) do
                                    local n=namestr(out[i])
                                    if n then info.row_names[#info.row_names+1]=n end
                                end
                                info.status='names_only'
                            else info.status='row_names_failed' end
                        end
                    end
                elseif short then info.status='different_row_struct' end
                emit('data_table',info)
            end
        end
    end
    emit('data_summary',{plan_status=status,plan_rows=#rows,objects_attempted=objects,values_recorded=records,field_probes=probes,
        native_member_iteration=false,table_row_values_supported=false})
end
return M

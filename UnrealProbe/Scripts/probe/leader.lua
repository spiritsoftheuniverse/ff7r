-- Opt-in bounded observation, never invoke a game method or read native memory.
local R = require('probe.reflection')
local J = require('probe.json')
local M = {}
local classes = {'EndLeaderChangeCameraModule','EndSimpleLeaderChangeCameraModule'}
local fields = {'CameraLeapTimeScale','AimLeapTime','EyeLeapTime'}
local function address(obj)
    if not R.valid(obj) then return nil end
    local n = R.safe(function() return obj:GetAddress() end)
    if math.type(n) == 'integer' and n > 0 and n % 8 == 0 then
        return string.format('0x%X',n)
    end
end
function M.new(path, id, emit, interval)
    local self = {path=path,id=id,scans=0,seen={},next_scan=1,followup=nil,
        last_scan=-10000, min_gap=math.max(1,math.ceil(250/interval)), failed=false}
    local function record(kind,row)
        row.capture_id=id
        row.observed_unix_s=os.time()
        emit(kind,row)
        if kind~='leader_instance' or self.failed then return end
        -- One bounded append per observed instance, no per-frame disk writes.
        local f=io.open(path,'ab')
        if not f then self.failed=true; emit('leader_status',{status='sidecar_open_failed',capture_id=id}); return end
        local ok=f:write(J.encode(row),'\n')
        local closed=f:close()
        if not ok or not closed then self.failed=true; emit('leader_status',{status='sidecar_write_failed',capture_id=id}) end
    end
    function self:poll(index,changed,marker)
        if changed then self.next_scan=index; self.followup=index+math.max(1,math.ceil(350/interval)); self.marker=marker end
        if self.scans>=12 or index-self.last_scan<self.min_gap then return end
        if not (self.next_scan and index>=self.next_scan or self.followup and index>=self.followup) then return end
        if self.next_scan and index>=self.next_scan then self.next_scan=nil
        elseif self.followup and index>=self.followup then self.followup=nil end
        self.last_scan=index; self.scans=self.scans+1
        if type(FindAllOf)~='function' then
            record('leader_status',{status='FindAllOf_unavailable',sample_index=index}); self.scans=12; return
        end
        for _,cls in ipairs(classes) do
            local ok,all=pcall(FindAllOf,cls)
            if not ok then all=nil end
            local count=type(all)=='table' and #all or 0
            local accepted=0
            for i=1,math.min(count,8) do
                local obj=all[i]
                local name=R.name(obj)
                local class=name and R.safe(function() return obj:GetClass() end)
                local cname=R.name(class)
                local objaddr, clsaddr=address(obj),address(class)
                if name and cname and cname:match('([%w_]+)$')==cls and
                    name:match('^'..cls..' ') and not name:find('Default__',1,true) then
                    accepted=accepted+1
                    local row={requested_class=cls,object=name,class=cname,address=objaddr,
                        class_address=clsaddr,sample_index=index,marker_index=self.marker,
                        scan=self.scans,fields={},missing=J.array(),address_status='unavailable'}
                    if objaddr and clsaddr then row.address_status='ue4ss_observed' end
                    for _,field in ipairs(fields) do
                        local value=R.field(obj,field)
                        if type(value)=='number' and value==value and math.abs(value)<math.huge then
                            row.fields[field]={value=value,lua_type='number'}
                        else row.missing[#row.missing+1]=field end
                    end
                    local key=objaddr or name
                    row.first_seen=self.seen[key]~=name
                    self.seen[key]=name
                    record('leader_instance',row)
                end
            end
            record('leader_scan',{requested_class=cls,sample_index=index,marker_index=self.marker,
                scan=self.scans,returned=count,accepted=accepted,truncated=count>8,status=ok and 'searched' or 'search_failed'})
        end
    end
    return self
end
return M

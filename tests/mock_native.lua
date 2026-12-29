package.path='UnrealProbe/Scripts/?.lua;'..package.path
local dir=assert(arg[1])
local function write(name, contents)
    local f=assert(io.open(dir..'/'..name,'wb')); assert(f:write(contents)); f:close()
end
write('unified.template.txt','profile=unified\n')
local old=package.loadlib
package.loadlib=function(_, symbol)
    if symbol=='UnrealProbeRecordingStart' then
        return function() write('unified.status.txt','recording') end
    elseif symbol=='UnrealProbeRecordingStop' then
        return function() write('unified.status.txt','exporting') end
    end
end
local native=require('probe.native').new({native_root=dir,capture_dir=dir})
assert(native:start('test')=='recording')
assert(native.output==dir..'/native_test.jsonl')
local f=assert(io.open(dir..'/unified.request.txt','rb'))
local request=f:read('*a'); f:close()
assert(request:find('clock_test.bin',1,true))
assert(not request:find('allow_experiment',1,true))
assert(native:stop()=='exporting')
assert(native:start('new')=='busy')
write('unified.status.txt','exported')
assert(native:start('new')=='recording')
native:stop()
package.loadlib=old
print('Mock native F8 handshake passed')

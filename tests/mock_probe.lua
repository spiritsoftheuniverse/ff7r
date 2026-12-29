-- Run from repository root: lua tests/mock_probe.lua <existing output dir>
local dir = assert(arg[1], 'supply an existing test output directory')
package.path = 'UnrealProbe/Scripts/?.lua;' .. package.path
local JSON = require('probe.json')
local Recorder = require('probe.recorder')
assert(JSON.encode(JSON.array()) == '[]')
assert(JSON.encode({a='a"b\\c\n', n=0/0}) == '{"a":"a\\"b\\\\c\\u000a","n":null}')
local r=Recorder.new(2,1024,512)
r:reset()
assert(r:add('test',{value=1}))
assert(r:add('test',{value=2}))
assert(not r:add('test',{value=3}))
assert(r.dropped==1 and #r.lines==2 and r.seq==3)
assert(r:export(dir..'/bounded.jsonl',{mode='mock'}))
local tiny=Recorder.new(5,200,100)
tiny:reset()
assert(not tiny:add('test', {long=string.rep('a',300)}))
assert(tiny.dropped==1 and tiny.bytes==0)
local function object(name, fields)
    local o=fields or {}
    function o:IsValid() return true end
    function o:GetFullName() return name end
    return o
end
local f=object('Function /Script/Engine.PlayerController:SetViewTargetWithBlend')
local c=object('Class /Script/Engine.PlayerCameraManager')
function c:IsClass() return true end
function c:GetSuperStruct() return nil end
function c:ForEachProperty(cb)
    cb({GetFName=function() return {ToString=function() return 'CameraCachePrivate' end} end,
        GetFullName=function() return 'StructProperty CameraCachePrivate' end})
end
function c:ForEachFunction(cb) cb(f) end
local cam=object('PlayerCameraManager /Game/Test.Camera', {CameraCachePrivate={POV={Location={X=1,Y=2,Z=3}, FOV=90}}})
function cam:GetClass() return c end
function cam:IsClass() return false end
local pc=object('PlayerController /Game/Test.Controller',{PlayerCameraManager=cam})
local keys, registered, loop, queue = {}, {}, nil, {}
Key={F6='F6',F7='F7',F8='F8',F9='F9',F10='F10',F11='F11'}
function RegisterKeyBind(k,cb) keys[k]=cb end
function ExecuteInGameThread(cb) queue[#queue+1]=cb end
local function flush()
    while #queue>0 do table.remove(queue,1)() end
end
local function press(k) keys[k](); flush() end
function LoopAsync(ms,cb) assert(ms==100); loop=cb end
function ForEachUObject(cb) cb(c,0,0); cb(cam,0,1) end
function FindFirstOf(name)
    if name=='PlayerCameraManager' then return cam end
    if name=='PlayerController' then return pc end
end
function StaticFindObject(path)
    if path=='/Script/Engine.PlayerController:SetViewTargetWithBlend' then return f end
end
function RegisterHook(path,pre,post)
    assert(not registered[path]); registered[path]={pre,post}; return 1,2
end
function UnregisterHook(path,pre,post)
    assert(pre==1 and post==2); registered[path]=nil
end
package.preload.local_config=function() return {capture_dir=dir} end
dofile('UnrealProbe/Scripts/main.lua')
assert(loop and next(keys))
press('F6')
press('F7')
press('F8')
loop(); loop(); assert(#queue==1); flush()
local path='/Script/Engine.PlayerController:SetViewTargetWithBlend'
local param={get=function() return pc end}
local number={get=function() return 0.25 end}
assert(select('#',registered[path][1](param,number))==0)
press('F9')
cam.CameraCachePrivate.POV.Location.X=10
loop(); flush()
assert(select('#',registered[path][2](param,number))==0)
press('F8')
press('F8') -- refused until export
press('F10')
press('F7')
assert(not next(registered))
print('Mock probe checks passed')

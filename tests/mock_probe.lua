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
local deferred=Recorder.new(2,1024,512,true)
deferred:reset()
assert(deferred:add('test',{value=1}))
assert(deferred:add('test',{long=string.rep('a',1000)}))
assert(not deferred:add('test',{value=3}))
assert(deferred:export(dir..'/deferred.jsonl',{mode='mock'}))
local function object(name, fields)
    local o=fields or {}
    function o:IsValid() return true end
    function o:GetFullName() return name end
    return o
end
local f=object('Function /Script/Engine.PlayerController:SetViewTargetWithBlend')
local c=object('Class /Script/End.EndPlayerCameraManager')
local base=object('Class /Script/Engine.PlayerCameraManager')
local controller_class=object('BlueprintGeneratedClass /Game/Test.EndPlayerControllerBP_C')
local native_calls=0
for _,cls in ipairs({base,c,controller_class}) do
    function cls:ForEachProperty() native_calls=native_calls+1; error('native iterator forbidden') end
    function cls:ForEachFunction() native_calls=native_calls+1; error('native iterator forbidden') end
end
local actor_path='/Game/Level/Game/EndGame.EndGame:PersistentLevel.EndCameraActor'
local actor_class=object('Class /Script/Engine.CameraActor')
local component_class=object('Class /Script/Engine.CameraComponent')
local component=object('CameraComponent '..actor_path..'.CameraComponent',{FieldOfView=75,CameraLagSpeed=2,RelativeLocation={X=5}})
function component:GetClass() return component_class end
local extra=object('CameraComponent '..actor_path..'.ExtraCamera',{FieldOfView=60})
function extra:GetClass() return component_class end
local actor=object('CameraActor '..actor_path,{CameraComponent=component,RootComponent=component})
function actor:GetClass() return actor_class end
local cam=object('EndPlayerCameraManager /Game/Test.Camera', {BlendTimeToGo=0.5,SwitchInterpolationSpeed=9,CameraCachePrivate={POV={Location={X=1,Y=2,Z=3}, FOV=90}}})
cam.ViewTarget={Target=actor}
function cam:GetClass() return c end
function cam:IsClass() return false end
local pc=object('EndPlayerControllerBP_C /Game/Test.Controller',{PlayerCameraManager=cam,Pawn=object('Cloud /Game/Test.Cloud')})
function pc:GetClass() return controller_class end
local keys, registered, loop, queue = {}, {}, nil, {}
Key={F6='F6',F7='F7',F8='F8',F9='F9',F10='F10',F11='F11'}
function RegisterKeyBind(k,cb) keys[k]=cb end
function ExecuteInGameThread(cb) queue[#queue+1]=cb end
local function flush()
    while #queue>0 do table.remove(queue,1)() end
end
local function press(k) keys[k](); flush() end
function LoopAsync(ms,cb) assert(ms==16); loop=cb end
function ForEachUObject() error('global scan forbidden in targeted discovery') end
local searches=0
function FindFirstOf(name)
    searches=searches+1
    if name=='EndPlayerCameraManager' then return cam end
    if name=='EndPlayerControllerBP_C' then return pc end
end
function StaticFindObject(path)
    if path=='/Script/Engine.PlayerController:SetViewTargetWithBlend' then return f end
    if path==actor_path then return actor end
    if path==actor_path..'.ExtraCamera' then return extra end
    assert(path~='/Game/Other.Unrelated')
end
function RegisterHook(path,pre,post)
    assert(not registered[path]); registered[path]={pre,post}; return 1,2
end
function UnregisterHook(path,pre,post)
    assert(pre==1 and post==2); registered[path]=nil
end
local plan=assert(io.open(dir..'/plan.tsv','w'))
plan:write('field\tmanager\tEndPlayerCameraManager\tSwitchInterpolationSpeed\n')
plan:write('field\tcamera_component\tCameraComponent\tCameraLagSpeed\n')
plan:write('object\tcamera_component\tCameraComponent\t'..actor_path..'.ExtraCamera\n')
plan:write('object\tcamera_component\tCameraComponent\t/Game/Other.Unrelated\n')
plan:close()
package.preload.local_config=function() return {capture_dir=dir,sdk_plan=dir..'/plan.tsv'} end
dofile('UnrealProbe/Scripts/main.lua')
assert(loop and next(keys))
press('F6')
assert(native_calls==0)
press('F7')
press('F8')
local initial_searches=searches
loop(); loop(); assert(#queue==1); flush()
local path='/Script/Engine.PlayerController:SetViewTargetWithBlend'
local param={get=function() return pc end}
local number={get=function() return 0.25 end}
assert(select('#',registered[path][1](param,number))==0)
press('F9')
cam.CameraCachePrivate.POV.Location.X=10
cam.BlendTimeToGo=0.25
pc.Pawn=object('Tifa /Game/Test.Tifa')
loop(); flush()
assert(searches==initial_searches)
assert(select('#',registered[path][2](param,number))==0)
press('F8')
press('F8') -- refused until export
press('F11') -- select minimal after stop, header must preserve transition mode
press('F10')
press('F7')
assert(not next(registered))
press('F11') -- empty
press('F8')
local empty_searches=searches
loop(); flush(); assert(searches==empty_searches)
-- Force coarse duration expiry while keeping the mock otherwise deterministic.
local actual_time=os.time
local future=actual_time()+21
os.time=function() return future end
loop(); flush()
os.time=actual_time
press('F10')
print('Mock probe checks passed')

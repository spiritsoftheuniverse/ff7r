-- Engine-level candidates, not asserted Rebirth-specific names.
-- Add exact loaded function paths from F6 output to local_config.lua.
return {
    id='rebirth_battle_camera',
    interpolation_terms={'blend','interp','lerp','damp','smooth','speed','lag','transition','switch'},
    hooks={
        '/Script/Engine.PlayerController:SetViewTargetWithBlend',
        '/Script/Engine.PlayerController:ClientSetViewTarget',
        '/Script/Engine.Controller:Possess',
        '/Script/Engine.Controller:UnPossess',
    },
    camera_discovery={
        actor_path='/Game/Level/Game/EndGame.EndGame:PersistentLevel.EndCameraActor',
        component_links={'CameraComponent','RootComponent'},
        actor_fields={{'CameraComponent'},{'RootComponent'},{'AutoActivateForPlayer'}},
        component_fields={{'FieldOfView'},{'AspectRatio'},{'ProjectionMode'},{'bUsePawnControlRotation'},
            {'bConstrainAspectRatio'},{'bEnableCameraLag'},{'CameraLagSpeed'},{'CameraRotationLagSpeed'},
            {'TargetArmLength'},{'AttachParent'}, {'RelativeLocation','X'},{'RelativeLocation','Y'},
            {'RelativeLocation','Z'},{'RelativeRotation','Pitch'},{'RelativeRotation','Yaw'},
            {'RelativeRotation','Roll'},{'ComponentVelocity','X'},{'ComponentVelocity','Y'},{'ComponentVelocity','Z'}},
    },
    samples={
        {role='manager',class='EndPlayerCameraManager', fallback='PlayerCameraManager', via={role='controller',class='EndPlayerControllerBP_C', fallback='PlayerController', field='PlayerCameraManager'}, paths={
            {'MainCameraActor'}, {'MainCameraActor','RootComponent','RelativeLocation','X'}, {'MainCameraActor','RootComponent','RelativeLocation','Y'}, {'MainCameraActor','RootComponent','RelativeLocation','Z'}, {'MainCameraActor','RootComponent','RelativeRotation','Pitch'}, {'MainCameraActor','RootComponent','RelativeRotation','Yaw'}, {'MainCameraActor','RootComponent','RelativeRotation','Roll'},
            {'CameraCachePrivate','POV','Location','X'},
            {'CameraCachePrivate','POV','Location','Y'},
            {'CameraCachePrivate','POV','Location','Z'},
            {'CameraCachePrivate','POV','Rotation','Pitch'},
            {'CameraCachePrivate','POV','Rotation','Yaw'},
            {'CameraCachePrivate','POV','Rotation','Roll'},
            {'CameraCachePrivate','POV','FOV'},
            {'ViewTarget','Target'}, {'PendingViewTarget','Target'},
            {'ViewTarget','POV','Location','X'}, {'ViewTarget','POV','Location','Y'},
            {'ViewTarget','POV','Location','Z'}, {'BlendTimeToGo'},
            {'PendingViewTarget','POV','Location','X'}, {'PendingViewTarget','POV','Location','Y'},
            {'PendingViewTarget','POV','Location','Z'}, {'CameraCachePrivate','TimeStamp'},
            {'BlendParams','BlendTime'}, {'BlendParams','BlendExp'}, {'BlendParams','BlendFunction'},
        }},
        {role='controller',class='EndPlayerControllerBP_C', fallback='PlayerController', paths={
            {'Pawn'}, {'Pawn','RootComponent','RelativeLocation','X'}, {'Pawn','RootComponent','RelativeLocation','Y'}, {'Pawn','RootComponent','RelativeLocation','Z'}, {'Pawn','RootComponent','RelativeRotation','Pitch'}, {'Pawn','RootComponent','RelativeRotation','Yaw'}, {'Pawn','RootComponent','RelativeRotation','Roll'}, {'PlayerCameraManager'}, {'ControlRotation','Pitch'},
            {'ControlRotation','Yaw'}, {'ControlRotation','Roll'},
        }},
    }
}

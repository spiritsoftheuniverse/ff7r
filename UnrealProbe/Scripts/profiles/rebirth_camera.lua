-- Engine-level candidates, not asserted Rebirth-specific names.
-- Add exact loaded function paths from F6 output to local_config.lua.
return {
    id='rebirth_battle_camera',
    discovery_terms={'camera','battle','lockon','lock_on','target','party','playercontroller'},
    hooks={
        '/Script/Engine.PlayerController:SetViewTargetWithBlend',
        '/Script/Engine.PlayerController:ClientSetViewTarget',
        '/Script/Engine.Controller:Possess',
        '/Script/Engine.Controller:UnPossess',
    },
    samples={
        {class='PlayerCameraManager', via={class='PlayerController', field='PlayerCameraManager'}, paths={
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
        }},
        {class='PlayerController', paths={
            {'Pawn'}, {'PlayerCameraManager'}, {'ControlRotation','Pitch'},
            {'ControlRotation','Yaw'}, {'ControlRotation','Roll'},
        }},
    }
}

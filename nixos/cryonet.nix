{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
with lib;
let
  cfg = config.services.cryonet;
in
{
  config = mkIf cfg.enable {
    users.groups.cryonet = { };
    users.users.cryonet = {
      group = "cryonet";
      isSystemUser = true;
    };
    environment.systemPackages = [ cfg.package ];

    systemd.network.networks."10-cryonet" = mkIf config.systemd.network.enable {
      matchConfig.Name = "${cfg.settings.interface-prefix}*";
      linkConfig.Unmanaged = true;
    };

    systemd.services.cryonet = {
      description = "Cryonet encrypted mesh";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig = {
        User = "cryonet";
        Group = "cryonet";
        RuntimeDirectory = "cryonet";
        RuntimeDirectoryMode = "0750";
        UMask = "0007";
        PrivateTmp = true;
        AmbientCapabilities = [
          "CAP_NET_ADMIN"
          "CAP_NET_RAW"
        ];
        ExecStart = utils.escapeSystemdExecArgs (
          [ (getExe' cfg.package "cryonet") ]
          ++ cli.toCommandLineGNU {
            formatArg = value: if isPath value then "${value}" else toString value;
          } cfg.settings
        );
        ExecReload = "${getExe' pkgs.coreutils "kill"} -HUP $MAINPID";
        Restart = "on-failure";
        RestartSec = 2;
      };
    };
  };
}

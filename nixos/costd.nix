{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
with lib;
let
  cfg = config.services.cryonet-costd;
in
{
  config = mkIf cfg.enable {
    services.bird.preCheckConfig = ''
      # At build time the daemon has not published interface overrides yet.
      sed -i '\|include "${cfg.configFile}";|d' bird.conf
    '';

    users.users.cryonet-costd = {
      isSystemUser = true;
      group = "bird";
      extraGroups = [ "cryonet" ];
    };

    # The include must exist before the initial BIRD configuration is parsed.
    systemd.tmpfiles.rules = [
      "d ${dirOf cfg.configFile} 0750 cryonet-costd bird -"
      "f ${cfg.configFile} 0640 cryonet-costd bird -"
    ];

    systemd.services.cryonet-costd = {
      description = "Cryonet Babel link costs";
      wantedBy = [ "multi-user.target" ];
      after = [
        "cryonet.service"
        "bird.service"
      ];
      wants = [
        "cryonet.service"
        "bird.service"
      ];
      serviceConfig =
        let
          birdc = getExe' config.services.bird.package "birdc";
        in
        {
          User = "cryonet-costd";
          Group = "bird";
          PrivateTmp = true;
          Restart = "on-failure";
          RestartSec = 2;
          ExecStart = utils.escapeSystemdExecArgs (
            [
              (getExe' config.services.cryonet.package "cryonet-costd")
              "--config"
              cfg.configFile
            ]
            # The default float formatter rounds small positive weights to zero.
            ++ cli.toCommandLineGNU { formatArg = builtins.toJSON; } cfg.settings
            ++ [
              config.services.cryonet.settings.ctl-path
              birdc
            ]
          );
          ExecStopPost = pkgs.writeShellScript "reset-babel-costs" ''
            set -e
            : > ${cfg.configFile}
            if ${getExe' pkgs.systemd "systemctl"} is-active --quiet bird.service; then
              ${birdc} configure
            fi
          '';
        };
    };
  };
}

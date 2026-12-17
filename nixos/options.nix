self:
{
  lib,
  pkgs,
  ...
}:
with lib;
{
  options.services.cryonet = {
    enable = mkEnableOption "Cryonet";
    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = literalExpression "cryonet.packages.${pkgs.stdenv.hostPlatform.system}.default";
    };

    settings = mkOption {
      description = "Long cryonet options, with lists for repeatable arguments. Timing defaults come from the daemon.";
      default = { };
      type = types.submodule {
        freeformType =
          with types;
          attrsOf (oneOf [
            bool
            int
            str
            (listOf str)
          ]);
        options = {
          ca = mkOption {
            type = types.path;
            description = "Trusted CA bundle.";
          };
          cert = mkOption {
            type = types.path;
            description = "Local node certificate.";
          };
          key = mkOption {
            type = types.strMatching "/.*";
            description = "Runtime path to the private key.";
          };
          network-cidr = mkOption { type = types.nonEmptyListOf types.str; };
          interface-prefix = mkOption {
            type = types.strMatching "[a-z0-9]{1,11}";
            default = "cn";
          };
          ctl-path = mkOption {
            type = types.str;
            default = "/run/cryonet/cryonet.ctl";
          };
        };
      };
    };
  };

  options.services.cryonet-costd = {
    enable = mkEnableOption "publishing Cryonet link costs to BIRD";
    configFile = mkOption {
      type = types.str;
      readOnly = true;
      default = "/run/cryonet-costd/babel-cost.conf";
    };
    settings = mkOption {
      description = "Numeric cryonet-costd options such as hop-cost, loss-weight and relay-penalty.";
      type = types.attrsOf types.ints.unsigned;
      default = { };
    };
  };
}

# L'icône dans la barre du bureau. Elle tourne tant que la session graphique est
# ouverte, mais dort tant que rien ne change.
{
  config,
  lib,
  pkgs,
  utils,
  ...
}:

let
  cfg = config.services.loquet;
in
{
  options.services.loquet.tray = {
    # Éteinte par défaut : un programme et une icône de plus dans chaque session.
    enable = lib.mkEnableOption "l'icône de Loquet dans la barre du bureau";

    terminal = lib.mkOption {
      type = lib.types.nonEmptyListOf lib.types.str;
      default = [ (lib.getExe pkgs.xdg-terminal-exec) ];
      defaultText = lib.literalExpression "[ (lib.getExe pkgs.xdg-terminal-exec) ]";
      example = [
        "alacritty"
        "-e"
      ];
      description = "La commande qui ouvre un terminal depuis l'icône. `loquet` y est ajouté à la fin. Par défaut, le terminal préféré du compte.";
    };
  };

  config = lib.mkIf (cfg.enable && cfg.tray.enable) {
    systemd.user.services.loquet-tray = {
      description = "Icône de Loquet dans la barre du bureau";
      wantedBy = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      # Les autres comptes n'ont pas accès à loquetd.
      unitConfig.ConditionGroup = "loquet";
      path = [
        config.systemd.package
        pkgs.libnotify
      ];
      serviceConfig = {
        ExecStart = utils.escapeSystemdExecArgs (
          [
            (lib.getExe' cfg.package "loquet")
            "tray"
            "--"
          ]
          ++ cfg.tray.terminal
        );
        Restart = "on-failure";
        RestartSec = 5;
      };
    };
  };
}

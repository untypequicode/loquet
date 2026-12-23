# La notification avant la fin d'une ouverture. Rien ne tourne en attendant :
# systemd lance `loquet notify` quand les ouvertures changent, et `loquet notify`
# arme un minuteur pour la prochaine fin. Un échec ici ne prolonge jamais un accès.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.loquet;

  # Le même chemin que dans `src/protocol.rs`.
  openingsChanged = "/run/loquet/openings-changed";

  session = {
    wantedBy = [ "graphical-session.target" ];
    partOf = [ "graphical-session.target" ];
    # Les autres comptes n'ont pas accès à loquetd.
    unitConfig.ConditionGroup = "loquet";
  };
in
{
  config = lib.mkIf cfg.enable {
    # Vide, et lisible par tous : il dit seulement qu'il y a du nouveau.
    systemd.tmpfiles.rules = [ "f ${openingsChanged} 0644 root root -" ];
    systemd.services.loquetd.serviceConfig.ReadWritePaths = [ "-${openingsChanged}" ];

    systemd.user.paths.loquet-notify = lib.recursiveUpdate session {
      description = "Changement des ouvertures de Loquet";
      pathConfig.PathChanged = openingsChanged;
    };

    # Lancé aussi à l'ouverture de la session, pour ce qui était déjà ouvert.
    systemd.user.services.loquet-notify = lib.recursiveUpdate session {
      # Un minuteur armé avant la fin de la session ne doit plus rien lancer après.
      requisite = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      description = "Notification avant la fin d'une ouverture de Loquet";
      path = [
        config.systemd.package
        pkgs.libnotify
      ];
      # Beaucoup d'ouvertures d'affilée ne sont pas une panne.
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = {
        ExecStart = "${lib.getExe' cfg.package "loquet"} notify";
        # `notify-send` retire alors sa notification.
        KillSignal = "SIGINT";
      };
    };
  };
}

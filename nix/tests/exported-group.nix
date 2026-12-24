# Groupe « Jeux d'été "2026" » de Loquet. Importe ce fichier dans ta config NixOS et reconstruis le
# système : le groupe devient permanent, actif dès le démarrage. Supprime ensuite celui de Loquet
# avec « loquet group remove <groupe> ».
#
# Le lien importé « lq-friends » s'appelle « wg-friends » dans ce code, et sa clé reste à fournir.
# Une fois le système reconstruit, retire l'ancien, car une clé ne peut pas servir à deux liens à la
# fois : « loquet group link <groupe> wg-friends » pour les autres groupes qui l'utilisent, puis
# « loquet link remove lq-friends ».
#
# Attention, accès sensible : T3 Code. Dans NixOS, il devient permanent : ouvert dès le démarrage,
# sans mot de passe ni limite de durée.
#
# Adresses retirées, car ce PC n'a pas d'adresse de la même famille, IPv4 ou IPv6, sur le lien :
# fd90::4, fd90::14.
{
  services.loquet = {
    links.wg-friends = {
      addresses = [ "10.90.0.2" ];
      # À fournir : Loquet n'exporte jamais la clé privée. Mets la valeur de PrivateKey, dans la
      # config WireGuard d'origine, dans un fichier secret hors du Nix store, puis donne ici son
      # chemin. Avec agenix, « age.secrets.wg-friends.file = ./wg-friends.age; » crée celui-ci.
      privateKeyFile = "/run/agenix/wg-friends";
      mtu = 1360;
      server = {
        publicKey = "8wRKHSUnkHMSMYp0ObY0uTXmsjnKSZXvzldchvmGGiY=";
        endpoint = "192.168.1.10:51820";
        # À fournir de la même façon : la valeur de PresharedKey. Avec agenix,
        # « age.secrets.wg-friends-psk.file = ./wg-friends-psk.age; ».
        presharedKeyFile = "/run/agenix/wg-friends-psk";
      };
      fullTunnel = {
        allow = true;
        dns = [ "192.0.2.53" ];
      };
    };
    services."Mon \"jeu\" $\${pc} \\" = {
      tcp = [ 8080 ];
      udp = [
        {
          from = 5000;
          to = 5001;
        }
      ];
    };
    groups."Jeux d'été \"2026\"" = {
      link = "wg-friends";
      members = {
        bob = {
          devices.portable.addresses = [ "10.90.0.4" ];
          incoming.tcp = [
            {
              from = 3490;
              to = 3699;
            }
            {
              from = 3701;
              to = 3780;
            }
          ];
          outgoing.tcp = [ 8080 ];
        };
        carol = { };
        "with".devices."pc 1".addresses = [
          "10.90.0.3"
          "10.90.0.9"
        ];
      };
      incoming = {
        tcp = [ 80 ];
        services = [
          "Mon \"jeu\" $\${pc} \\"
          "Minecraft"
        ];
      };
      outgoing.tcp = [ 80 ];
    };
  };
}

# Groupe « Jeux d'été "2026" » de Loquet. Importe ce fichier dans ta config NixOS et reconstruis le
# système : le groupe devient permanent, actif dès le démarrage. Supprime ensuite celui de Loquet
# avec « loquet group remove <groupe> ».
#
# Attention, accès sensible : T3 Code. Dans NixOS, il devient permanent : ouvert dès le démarrage,
# sans mot de passe ni limite de durée.
#
# Adresses retirées, car ce PC n'a pas d'adresse de la même famille, IPv4 ou IPv6, sur le lien :
# fd90::4, fd90::14.
{
  services.loquet = {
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

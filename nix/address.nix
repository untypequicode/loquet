# Une adresse IP seule. Une plage est refusée : elle ferait passer par le tunnel
# plus que les membres. `nft` vérifie le reste à la compilation.
{ lib }:

rec {
  isIPv6 = lib.hasInfix ":";

  type = lib.mkOptionType {
    name = "address";
    description = "adresse IPv4 ou IPv6, sans longueur de préfixe";
    check =
      value:
      lib.isString value
      && (
        builtins.match "[0-9]{1,3}(\\.[0-9]{1,3}){3}" value != null
        || builtins.match "[0-9a-fA-F]*:[0-9a-fA-F:]*" value != null
      );
    merge = lib.mergeEqualOption;
  };

  # L'adresse avec le préfixe qui ne couvre qu'elle.
  toHostPrefix = address: "${address}/${if isIPv6 address then "128" else "32"}";
}

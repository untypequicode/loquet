# La même image que celle de relay/Dockerfile, faite par Nix.
{ dockerTools, loquet-relay }:

let
  user = "65532:65532";
in
dockerTools.buildLayeredImage {
  # Le nom attendu par relay/compose.yaml.
  name = "ghcr.io/untypequicode/loquet-relay";
  tag = "latest";
  contents = [ loquet-relay ];
  fakeRootCommands = ''
    mkdir data
    chown ${user} data
  '';
  config = {
    Entrypoint = [ "/bin/loquet-relay" ];
    User = user;
    ExposedPorts."51877/udp" = { };
    # En nanosecondes.
    Healthcheck = {
      StartPeriod = 10000000000;
      StartInterval = 1000000000;
      Test = [
        "CMD"
        "/bin/loquet-relay"
        "health"
      ];
    };
  };
}

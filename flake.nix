{
  description = "box - frictionless sandboxing tool";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems
        (system: f system nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (system: pkgs: rec {
        box = pkgs.stdenv.mkDerivation {
          pname = "box";
          version = "0.1.0";
          dontUnpack = true;

          nativeBuildInputs = [ pkgs.makeWrapper pkgs.python3 ];

          installPhase = ''
            install -Dm755 ${./box.py} $out/bin/box
            install -Dm755 ${./runtime/entry.sh} $out/share/box/entry.sh
            install -Dm644 ${./runtime/policy.nft} $out/share/box/policy.nft
            install -Dm644 ${./runtime/resolv.conf} $out/share/box/resolv.conf
            install -Dm644 ${./runtime/box.toml} $out/share/box/box.toml
            install -Dm644 ${./completions/_box} $out/share/zsh/site-functions/_box
            patchShebangs $out/bin/box
            wrapProgram $out/bin/box --prefix PATH : ${pkgs.lib.makeBinPath [
              pkgs.bubblewrap # sandbox construction (bwrap)
              pkgs.passt      # user-mode networking (pasta)
              pkgs.nftables   # egress policy inside the network namespace (nft)
              pkgs.util-linux # namespace entry (nsenter)
            ]}
          '';

          doInstallCheck = true;
          installCheckPhase = ''
            python3 -m py_compile ${./box.py}
          '';
        };
        default = box;
      });

      apps = forAllSystems (system: pkgs: rec {
        box = {
          type = "app";
          program = "${self.packages.${system}.box}/bin/box";
        };
        default = box;
      });
    };
}

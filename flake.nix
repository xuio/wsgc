{
  description = "wsgc: deterministic, AI-aware workspace garbage collector";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs =
    {
      self,
      nixpkgs,
    }:
    let
      supportedSystems = [
        "aarch64-darwin"
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          wsgc = pkgs.rustPlatform.buildRustPackage {
            pname = "wsgc";
            version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;

            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ pkgs.sqlite ];
            nativeCheckInputs = [ pkgs.git ];

            meta = with pkgs.lib; {
              description = "Deterministic, AI-aware workspace garbage collector for build caches, worktrees, and simulation outputs";
              homepage = "https://github.com/xuio/wsgc";
              license = licenses.mit;
              mainProgram = "wsgc";
              platforms = supportedSystems;
            };
          };
          default = self.packages.${system}.wsgc;
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              rustfmt
              clippy
              pkg-config
              sqlite
            ];
          };
        }
      );

      checks = forAllSystems (system: {
        wsgc = self.packages.${system}.wsgc;
      });

      nixosModules.default = import ./nix/nixos-module.nix { inherit self; };
      darwinModules.default = import ./nix/darwin-module.nix { inherit self; };
    };
}

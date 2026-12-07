{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.05";
    nixpkgs-unstable.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, nixpkgs-unstable, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        unstable = nixpkgs-unstable.legacyPackages.${system};
        # The Rust toolchain comes from unstable.
        rustPlatform = unstable.rustPlatform;
        cosignerd = rustPlatform.buildRustPackage {
          pname = "snot";
          version = "0.1.0";
          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            filter = path: type:
              let base = baseNameOf path; in
              !(pkgs.lib.hasPrefix "." base && base != ".gitignore")
              && base != "target";
          };
          cargoLock.lockFile = ./Cargo.lock;
          # Builds every crate.
          cargoBuildFlags = [ "--workspace" ];
          # Tests need a postgres server; run them in the dev shell instead.
          doCheck = false;
        };
      in
      {
        packages = {
          default = cosignerd;
          snot = cosignerd;
        };

        checks.build = cosignerd;

        # secp256k1-sys compiles C with the compiler mkShell brings, clang on macOS. Not gcc:
        # there it links test binaries that abort on a panic instead of failing the test.
        devShells.default = pkgs.mkShell {
          packages = (with unstable; [
            cargo
            rustc
            rustfmt
            clippy
            rust-analyzer
          ]) ++ (with pkgs; [
            pkg-config
            just

            # registry tests start a temporary postgres
            postgresql
            diesel-cli
          ]);

          RUST_SRC_PATH = "${rustPlatform.rustLibSrc}";
        };
      });
}

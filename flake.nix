{
	inputs = {
		nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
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
				# Pinned like the bark repo's: another version churns every generated client file.
				openapiGeneratorCli =
					assert pkgs.lib.assertMsg (pkgs.openapi-generator-cli.version == "7.22.0")
						("openapi-generator-cli is ${pkgs.openapi-generator-cli.version}, expected 7.22.0; "
							+ "regenerate the clients and bump this pin");
					pkgs.openapi-generator-cli;
				# Release build of one binary of the workspace.
				mkDaemon = { pname, cargoBuildFlags }: rustPlatform.buildRustPackage {
					inherit pname cargoBuildFlags;
					version = "0.1.0";
					src = pkgs.lib.cleanSourceWith {
						src = ./.;
						filter = path: type:
							let base = baseNameOf path; in
							!(pkgs.lib.hasPrefix "." base && base != ".gitignore")
							&& base != "target";
					};
					cargoLock.lockFile = ./Cargo.lock;
					# Tests need a postgres server; run them in the dev shell instead.
					doCheck = false;
					meta.mainProgram = pname;
				};
				cosignerd = mkDaemon {
					pname = "cosignerd";
					cargoBuildFlags = [ "-p" "snot-cosignerd" "--bin" "cosignerd" ];
				};
				registryd = mkDaemon {
					pname = "registryd";
					cargoBuildFlags = [ "-p" "snot-registry" "--bin" "registryd" "--features" "server" ];
				};
			in
			{
				packages = {
					default = cosignerd;
					inherit cosignerd registryd;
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
						glab

						# registry tests start a temporary postgres
						postgresql
						diesel-cli
					]) ++ [ openapiGeneratorCli ];

					RUST_SRC_PATH = "${rustPlatform.rustLibSrc}";
				};
			});
}

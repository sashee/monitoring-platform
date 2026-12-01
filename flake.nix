{
  description = "monitoring-platform: an OTLP/HTTP receiver storing device measurements in SQLite, and a clock-correcting collector";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      packageFor = pkgs: pkgs.callPackage ./nix/package.nix { };
      # Every system nixpkgs exposes to flakes that nix/package.nix's meta.platforms (linux)
      # accepts. Not read from the package itself: that would instantiate nixpkgs for every
      # non-linux system on each evaluation.
      systems = lib.intersectLists lib.systems.flakeExposed lib.platforms.linux;
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      vmSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    {
      # For consumers that want it built against their own nixpkgs. The module's default
      # `package` does the same without this.
      overlays.default = final: _prev: {
        monitoring-platform = packageFor final;
      };

      # The same files a host imports by path when it takes this repository as a
      # `flake = false` input (SPEC.md §9.3).
      nixosModules = {
        default = ./nix/module.nix;
        collector = ./nix/collector-module.nix;
      };

      packages = forAllSystems (
        pkgs:
        let
          monitoring-platform = packageFor pkgs;
        in
        {
          inherit monitoring-platform;
          default = monitoring-platform;
        }
      );

      # The checks that say whether monitoring-platform works, built with the given package
      # set: the package, whose build runs the Rust suite, the browser test, and the NixOS VM
      # tests (`vm-*`). For a host that builds the service with its own nixpkgs and so has to
      # test it with that nixpkgs too; `checks` below pins them to this flake's lock. A thin
      # wrapper over nix/checks.nix, which a `flake = false` consumer imports directly.
      lib.checksFor = pkgs: import ./nix/checks.nix { inherit pkgs; };

      # checksFor plus clippy. The VM and browser tests are only wired up for the systems CI
      # runs; clippy only on x86_64, since its findings do not depend on the architecture.
      checks = forAllSystems (
        pkgs:
        let
          inherit (pkgs.stdenv.hostPlatform) system;
          works = self.lib.checksFor pkgs;
        in
        (if lib.elem system vmSystems then works else { inherit (works) package; })
        // lib.optionalAttrs (system == "x86_64-linux") (
          import ./nix/lint.nix {
            inherit pkgs;
            inherit (works) package;
          }
        )
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.monitoring-platform ];
          packages = with pkgs; [
            clippy
            rust-analyzer
          ];
        };
      });
    };
}

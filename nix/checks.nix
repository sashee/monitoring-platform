# Every check that says whether monitoring-platform works, built with the given package set:
#
#   import "${monitoring-platform}/nix/checks.nix" { inherit pkgs; }
#   # => { package; browser-passkeys; vm-platform; vm-restart; ... }
#
# - package: the package, whose build (doCheck) runs the whole Rust suite.
# - browser-passkeys: passkeys in Chromium against that package (./tests/browser.nix).
# - vm-*: the NixOS VM tests (./tests/lib.nix), on this repo's own minimal machine.
#
# An attrset of derivations, one per check, so a host that builds the service with its own
# nixpkgs — which is what the module's default `package` does — runs exactly these with that
# nixpkgs and gets new checks without editing anything. How the service fits the host's real
# configuration is not tested here; that is the host repository's to add on top (SPEC.md §11.1).
#
# Lint is left out. It judges the source, which is the same whichever nixpkgs builds it, and a
# toolchain bump that adds a lint is no reason to fail a host's update.
{ pkgs }:
let
  inherit (pkgs) lib;
  # The same derivation the VM tests' module builds by default: same file, same package set.
  package = pkgs.callPackage ./package.nix { };
in
{
  inherit package;
  browser-passkeys = import ./tests/browser.nix { inherit pkgs package; };
}
// lib.mapAttrs' (name: test: lib.nameValuePair "vm-${name}" test) (
  import ./tests/lib.nix { inherit pkgs; }
)

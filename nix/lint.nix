# The lint gate, as a flake check so CI runs it like any other check. Built from the package's
# own source and toolchain, so a new clippy lint can only appear with a reviewed (or
# CI-gated) nixpkgs bump, never from whatever channel the runner happens to have.
#
# No rustfmt check: the code is not rustfmt-clean, so adding one needs a one-time reformat
# first (SPEC.md §10.4).
{ pkgs, package }:

{
  # `cargo clippy` over every target of every workspace member, warnings fatal. Reuses the
  # package's vendored dependencies; only the build step differs. --workspace for the same
  # reason the package passes it: the root is also a package, so cargo's default member
  # selection would lint the receiver alone.
  clippy = package.overrideAttrs (old: {
    pname = "${old.pname}-clippy";
    nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
    buildPhase = ''
      runHook preBuild
      cargo clippy --workspace --all-targets --offline -- -D warnings
      runHook postBuild
    '';
    doCheck = false;
    installPhase = "touch $out";
  });
}

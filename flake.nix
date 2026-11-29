{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs";
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flakever.url = "github:numinit/flakever";
    puredarwin.url = "git+https://github.com/LilithSemi/PureDarwin.git?ref=chock-linux-brackish&submodules=1";
  };

  outputs =
    {
      self,
      nixpkgs,
      treefmt-nix,
      flakever,
      puredarwin,
      ...
    }@inputs:
    let
      inherit (nixpkgs) lib;

      nameValuePair = name: value: { inherit name value; };
      genAttrs = names: f: builtins.listToAttrs (map (n: nameValuePair n (f n)) names);
      allSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      manifestVersion =
        let
          matched = builtins.match ".*\n[ ]*\\.version = \"([^\"]+)\",.*" (builtins.readFile ./build.zig.zon);
        in
        if matched == null then throw "build.zig.zon has no .version to read" else builtins.head matched;

      flakeverConfig = flakever.lib.mkFlakever {
        inherit inputs;

        digits = [
          1
          2
          2
        ];
      };

      forAllSystems =
        f:
        genAttrs allSystems (
          system:
          f {
            inherit system;
            pkgs = import nixpkgs {
              inherit system;
              overlays = [ self.overlays.default ];
              config.allowUnfree = true;
            };
          }
        );

      treefmtEval = forAllSystems ({ pkgs, ... }: treefmt-nix.lib.evalModule pkgs (import ./treefmt.nix));
    in
    {
      # Only `-unstable` is stamped. A release candidate is named by a person
      # and cut once, so `0.1.0-rc1` must come out exactly as written.
      versionTemplate =
        if lib.hasSuffix "-unstable" manifestVersion then
          "${manifestVersion}-<lastModifiedDate>-<rev>"
        else
          manifestVersion;

      overlays.default = final: prev: {
        chock = final.callPackage ./pkgs/chock {
          flakever = flakeverConfig;
          zig = final.zig_0_17;
          darwinSdk =
            if final.stdenv.hostPlatform.system == "aarch64-linux" then
              puredarwin.legacyPackages.aarch64-linux.toolchain.apple-sdk
            else
              null;
        };
      };

      nixosModules.chock-daemon = import ./nix/modules/nixos-daemon.nix;
      homeManagerModules = {
        default = import ./nix/modules/home-manager.nix;
        chock = import ./nix/modules/home-manager.nix;
      };

      devShells = forAllSystems (
        { pkgs, ... }:
        {
          default = pkgs.chock.shell;
          release = pkgs.mkShellNoCC {
            packages = [
              pkgs.gnutar
              pkgs.gzip
            ];
          };
        }
      );

      packages = forAllSystems (
        { system, pkgs, ... }:
        let
          # **The guest images are built on Linux and nowhere else.** A guest is
          # Linux whatever the host is, which is the whole reason the microVM driver
          # closes the Darwin gap, but a Mac cannot build a Linux kernel's module
          # closure without a Linux builder. Offering them there had a macOS runner
          # try and fail on exactly that.
          #
          # **And on a machine of the guest's own architecture.** `guestPkgs` is this
          # system's own, so `packages.x86_64-linux.guest-kernel` is a derivation for
          # x86_64: an aarch64 machine needs an x86_64 remote builder, or the x86 CI
          # runner, to produce it. See `docs/security/microvm.md`.
          #
          # A Mac takes the optional aarch64 guest archive from a release, or
          # uses a configured Linux builder. See `docs/security/microvm.md`.
          guest = import ./pkgs/chock/guest.nix {
            inherit lib;
            hostPkgs = pkgs;
            guestPkgs = pkgs;
          };
        in
        {
          default = pkgs.chock;
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # The two things a microVM guest boots, each its own derivation. The
          # release workflow puts them in an optional architecture archive.
          guest-kernel = guest.kernel;
          guest-initrd = guest.initrd;
        }
        // lib.optionalAttrs (pkgs.stdenv.hostPlatform.isLinux && pkgs.stdenv.hostPlatform.isx86_64) {
          inherit (pkgs.chock) android;
        }
        // lib.optionalAttrs (system == "aarch64-linux") {
          inherit (pkgs.chock) darwin;
        }
      );

      formatter = forAllSystems ({ system, ... }: treefmtEval.${system}.config.build.wrapper);

      checks = forAllSystems (
        { system, pkgs, ... }:
        {
          inherit (pkgs) chock;
          formatting = treefmtEval.${system}.config.build.check self;
        }
        // lib.optionalAttrs (lib.hasSuffix "-linux" system) {
          nixos-daemon = import ./nix/tests/daemon.nix { inherit pkgs self; };
          nixos-daemon-local = import ./nix/tests/daemon-local.nix { inherit pkgs self; };
          nixos-daemon-git-forge = import ./nix/tests/daemon-git-forge.nix { inherit pkgs self; };
        }
      );
    };
}

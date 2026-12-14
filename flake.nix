{
  description = "malbox - automated malware analysis sandbox";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    git-hooks = {
      url = "github:cachix/git-hooks.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      git-hooks,
    }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
        config.allowUnfree = true;
      };
      lib = pkgs.lib;

      # Windows cross-compilation packages
      # dontDisableStatic preserves the .a static archives needed by the linker.
      # See: https://discourse.nixos.org/t/statically-linked-mingw-binaries/38395/3
      mingwCrt = pkgs.pkgsCross.mingw-msvcrt-x86_64.windows.mingw_w64.overrideAttrs {
        dontDisableStatic = true;
      };
      mingwPthreadsWin = pkgs.pkgsCross.mingw-msvcrt-x86_64.windows.pthreads.overrideAttrs {
        dontDisableStatic = true;
      };

      # Rust's std for x86_64-pc-windows-gnu links -l:libpthread.a, but the Nix MinGW
      # toolchain uses MCF threads and doesn't ship winpthreads.
      mingwPthreads = pkgs.runCommand "mingw-libpthread" { } ''
        mkdir -p $out/lib
        ${pkgs.stdenv.cc.bintools}/bin/ar crs $out/lib/libpthread.a
      '';

      mingwMcfgthreads = pkgs.pkgsCross.mingw-msvcrt-x86_64.windows.mcfgthreads;
      mingwCc = pkgs.pkgsCross.mingw-msvcrt-x86_64.stdenv.cc;

      # Static musl guest plugins: cc-rs C code (e.g. aws-lc-sys) must be compiled
      # against musl, not the shell's glibc headers.
      muslCc = pkgs.pkgsCross.musl64.stdenv.cc;

      rustToolchain = pkgs.rust-bin.stable.latest.default.override {
        extensions = [
          "rust-src"
          "rust-analyzer"
          "clippy"
          "rustfmt"
        ];
        targets = [
          "x86_64-pc-windows-gnu"
          "x86_64-unknown-linux-gnu"
          "x86_64-unknown-linux-musl"
          # WASM plugins and their guest SDK.
          "wasm32-wasip2"
        ];
      };

      gitHooksCheck = git-hooks.lib.${system}.run {
        src = ./.;
        # Use the shell's toolchain: nixpkgs' older cargo/clippy can't reuse the
        # target dir it builds and lacks its lints.
        tools = {
          cargo = rustToolchain;
          clippy = rustToolchain;
          rustfmt = rustToolchain;
        };
        hooks = {
          cargo-check.enable = true;
          clippy.enable = true;
          rustfmt.enable = true;
        };
        settings = {
          rust.cargoManifestPath = "./back-end/Cargo.toml";
        };
      };

      # Per-directory package sets
      backendPackages =
        [ rustToolchain ]
        ++ (with pkgs; [
          # Database
          sqlx-cli
          postgresql_16
          process-compose

          # Build tools
          pkg-config
          cmake
          gcc
          flex
          bison
          dtc
          llvm
          clang
          protoc-gen-rust
          protobuf

          # Rust tools
          cargo-watch
          cargo-nextest
          git-cliff
          maturin

          # Languages
          (python3.withPackages (ps: [
            ps.pywinrm
            ps.pytest
          ]))
          perl

          ruff

          # Infrastructure
          packer
          ansible

          # Utilities
          file
          _7zz
          uv
          cosign
          innoextract
          gnupg

          # MinGW cross-compilation toolchain
          mingwCc.cc
          mingwCc.bintools
        ]);

      backendBuildInputs = with pkgs; [
        libGL
        glib
        zlib
        pixman
        libllvm
        libvirt
        libclang.lib
      ];

      backendEnv = {
        LIBCLANG_PATH = "${pkgs.libclang.lib}/lib";
        BINDGEN_EXTRA_CLANG_ARGS = ''-I"${pkgs.glibc.dev}/include"'';
        LD_LIBRARY_PATH = lib.makeLibraryPath [
          pkgs.llvm
          pkgs.clang
          pkgs.libclang.lib
          pkgs.libvirt
        ];
        # Nix glibc can't read the host's locale archive; without this, any
        # LANG other than C/C.UTF-8 makes initdb (and others) reject the locale.
        LOCALE_ARCHIVE = "${pkgs.glibcLocales}/lib/locale/locale-archive";
        DATABASE_URL = "postgres://postgres@localhost:5432/malbox";
        CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = "${mingwCc}/bin/${mingwCc.targetPrefix}gcc";
        # The shell's CC/CXX is the host clang; cc-rs builds (e.g. aws-lc-sys) for the
        # Windows target need the MinGW compilers and archiver instead, plus the
        # winpthreads headers (sched.h) the MCF-thread toolchain doesn't ship.
        CC_x86_64_pc_windows_gnu = "${mingwCc}/bin/${mingwCc.targetPrefix}gcc";
        CXX_x86_64_pc_windows_gnu = "${mingwCc}/bin/${mingwCc.targetPrefix}g++";
        AR_x86_64_pc_windows_gnu = "${mingwCc.bintools}/bin/${mingwCc.targetPrefix}ar";
        CFLAGS_x86_64_pc_windows_gnu = "-I${mingwPthreadsWin}/include";
        CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS = "-L native=${mingwCrt}/lib -L native=${mingwPthreadsWin}/lib -L native=${mingwPthreads}/lib -L native=${mingwMcfgthreads}/lib";
        MINGW_LIB_PATH = "${mingwCrt}/lib:${mingwMcfgthreads}/lib:${mingwPthreadsWin}/lib";
        MINGW_INCLUDE_PATH = "${mingwMcfgthreads.dev}/include";
        CC_x86_64_unknown_linux_musl = "${muslCc}/bin/${muslCc.targetPrefix}gcc";
        CXX_x86_64_unknown_linux_musl = "${muslCc}/bin/${muslCc.targetPrefix}g++";
        AR_x86_64_unknown_linux_musl = "${muslCc.bintools}/bin/${muslCc.targetPrefix}ar";
      };

      frontendPackages = with pkgs; [
        nodejs
        pnpm
      ];

      docsPackages = with pkgs; [
        nodejs
        pnpm
      ];
    in
    {
      checks.${system} = {
        git-hooks = gitHooksCheck;
      };

      formatter.${system} = pkgs.nixfmt;

      devShells.${system} = {
        default = pkgs.mkShell (
          backendEnv
          // {
            inherit (gitHooksCheck) shellHook;
            packages = [ pkgs.nixd ] ++ backendPackages ++ frontendPackages ++ docsPackages;
            buildInputs = backendBuildInputs;
          }
        );

        backend = pkgs.mkShell (
          backendEnv
          // {
            inherit (gitHooksCheck) shellHook;
            packages = backendPackages;
            buildInputs = backendBuildInputs;
          }
        );

        frontend = pkgs.mkShell {
          packages = frontendPackages;
        };

        docs = pkgs.mkShell {
          packages = docsPackages;
        };
      };
    };
}

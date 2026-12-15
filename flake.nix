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

      # Cross-compilation env for Windows and static musl targets; shared by the dev
      # shells and the toolchain image.
      crossEnv = {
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
      }
      // crossEnv;

      frontendPackages = with pkgs; [
        nodejs
        pnpm
      ];

      docsPackages = with pkgs; [
        nodejs
        pnpm
      ];

      # Release packages and container images
      version = (lib.importTOML ./back-end/Cargo.toml).workspace.package.version;
      # Same release as rustToolchain, without rust-src: with rust-src, rustc writes std's
      # panic locations as toolchain store paths, which pulls the whole toolchain into the
      # package closure.
      rustBuildToolchain = pkgs.rust-bin.stable.latest.minimal;
      rustPlatform = pkgs.makeRustPlatform {
        cargo = rustBuildToolchain;
        rustc = rustBuildToolchain;
      };

      # Daemon (every provider) and CLI.
      malbox = rustPlatform.buildRustPackage {
        pname = "malbox";
        inherit version;
        src = ./back-end;
        # No git dependencies in the lock.
        cargoLock.lockFile = ./back-end/Cargo.lock;
        cargoBuildFlags = [
          "-p"
          "malboxd"
          "-p"
          "malbox"
          "--features"
          "malboxd/provider-container"
        ];
        # Tests need PostgreSQL; backend.yml runs them.
        doCheck = false;
        # Build aws-lc-sys, zstd-sys and libsqlite3-sys from their vendored sources, as
        # the release binaries do, instead of nixpkgs' system-library default.
        dontCargoUseSystemLibs = true;
        nativeBuildInputs = [
          pkgs.pkg-config
          pkgs.protobuf
          rustPlatform.bindgenHook
        ];
        # virt-sys (pkg-config libvirt), magic-sys (-lmagic + magic.mgc)
        buildInputs = [
          pkgs.libvirt
          pkgs.file
        ];
        env.SQLX_OFFLINE = "true";
      };

      # abi3 Python plugin SDK wheel at $out/*.whl.
      malboxPythonSdk = pkgs.stdenv.mkDerivation {
        pname = "malbox-plugin-sdk-wheel";
        inherit version;
        src = ./back-end;
        cargoDeps = rustPlatform.importCargoLock { lockFile = ./back-end/Cargo.lock; };
        nativeBuildInputs = [
          rustPlatform.cargoSetupHook
          rustPlatform.bindgenHook
          rustBuildToolchain
          pkgs.maturin
          pkgs.python3
          pkgs.protobuf
        ];
        env.SQLX_OFFLINE = "true";
        buildPhase = ''
          runHook preBuild
          maturin build --release --offline --target x86_64-unknown-linux-gnu --compatibility linux \
            --manifest-path crates/malbox-plugin-sdk-python/Cargo.toml --out dist
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          install -Dm644 -t $out dist/*.whl
          runHook postInstall
        '';
      };

      # Web UI SPA at $out/ (index.html, ...).
      malboxWeb = pkgs.stdenv.mkDerivation (finalAttrs: {
        pname = "malbox-web";
        inherit version;
        src = ./front-end;
        pnpmDeps = pkgs.fetchPnpmDeps {
          inherit (finalAttrs) pname version src;
          fetcherVersion = 5;
          # Update whenever pnpm-lock.yaml changes: set lib.fakeHash, build
          # .#malbox-web and paste the "got:" hash.
          hash = "sha256-KVL2vqI6C5l4h2bdCkQz+N5eZRs+TSl3B+nxd4e4UIg=";
        };
        nativeBuildInputs = [
          pkgs.nodejs
          pkgs.pnpm
          pkgs.pnpmConfigHook
        ];
        buildPhase = ''
          runHook preBuild
          pnpm exec svelte-kit sync
          pnpm build
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          cp -r build $out
          runHook postInstall
        '';
      });

      # /usr/share/malbox in the images: web UI, Python SDK wheel, Ansible playbooks.
      malboxShare = pkgs.runCommand "malbox-share-${version}" { } ''
        mkdir -p $out/usr/share/malbox
        cp -r --no-preserve=mode ${malboxWeb} $out/usr/share/malbox/web
        cp -r --no-preserve=mode ${malboxPythonSdk} $out/usr/share/malbox/python
        cp -r --no-preserve=mode ${./back-end/configuration/infrastructure/ansible} $out/usr/share/malbox/ansible
      '';

      # `ansible` bundles the community.docker, ansible.windows, community.windows and
      # chocolatey.chocolatey collections the playbooks use.
      ansibleEnv = pkgs.python3.withPackages (ps: [
        ps.ansible
        ps.ansible-core
        ps.pywinrm
        ps.docker
        ps.requests
      ]);

      imageEnv = [
        "PATH=/bin:/usr/bin"
        "HOME=/root"
        "LANG=C.UTF-8"
        "XDG_CONFIG_HOME=/etc" # config_dir  = /etc/malbox
        "XDG_DATA_HOME=/var/lib" # data_dir    = /var/lib/malbox
        "XDG_CACHE_HOME=/var/cache" # cache_dir   = /var/cache/malbox
        "XDG_STATE_HOME=/var/lib/malbox/state" # state_dir   = /var/lib/malbox/state/malbox
        "MALBOX_CONTAINER=1"
        "MALBOX_CONFIG=/etc/malbox/malbox.toml"
        "MALBOX_PYTHON_SDK_WHEEL=/usr/share/malbox/python"
        "UV_PYTHON_INSTALL_DIR=/var/lib/malbox/uv/python" # venv interpreters survive image upgrades
        "UV_CACHE_DIR=/var/cache/malbox/uv"
        "UV_LINK_MODE=copy"
        "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt"
        # Prebuilt host plugins and uv-managed Pythons are FHS binaries; nix-ld runs them.
        "NIX_LD=${pkgs.stdenv.cc.bintools.dynamicLinker}"
        "NIX_LD_LIBRARY_PATH=${
          lib.makeLibraryPath [
            pkgs.stdenv.cc.cc.lib
            pkgs.zlib
          ]
        }"
      ];

      runtimeContents = [
        malbox
        malboxShare
        ansibleEnv
        pkgs.openssh
        pkgs.git
        pkgs.uv
        pkgs.curl
        pkgs.tini
        pkgs.nix-ld
        pkgs.bashInteractive
        pkgs.coreutils
        pkgs.gnugrep
        pkgs.dockerTools.binSh
        pkgs.dockerTools.usrBinEnv
        pkgs.dockerTools.caCertificates
        pkgs.dockerTools.fakeNss
      ];

      imageExtraCommands = ''
        mkdir -p tmp root run var lib64
        chmod 1777 tmp
        chmod 0700 root
        ln -s /run var/run
        ln -s ${pkgs.nix-ld}/libexec/nix-ld lib64/ld-linux-x86-64.so.2
      '';

      # Image tag and version label: the release tag CI passes in MALBOX_IMAGE_VERSION (read
      # only with --impure), else the Cargo version, which every pre-release shares.
      imageVersion =
        let
          releaseTag = builtins.getEnv "MALBOX_IMAGE_VERSION";
        in
        if releaseTag == "" then version else releaseTag;

      imageLabels = {
        "org.opencontainers.image.source" = "https://github.com/MalboxSandbox/malbox";
        "org.opencontainers.image.version" = imageVersion;
      };

      # Runtime image: malboxd as root, hypervisors reached through host sockets.
      malboxImage = pkgs.dockerTools.buildLayeredImage {
        name = "ghcr.io/malboxsandbox/malbox";
        tag = imageVersion;
        contents = runtimeContents;
        extraCommands = imageExtraCommands;
        config = {
          # tini reaps orphaned plugin grandchildren.
          Entrypoint = [
            "${pkgs.tini}/bin/tini"
            "--"
          ];
          Cmd = [ "${malbox}/bin/malboxd" ];
          Env = imageEnv;
          # Relative playbook paths resolve here.
          WorkingDir = "/etc/malbox";
          Labels = imageLabels;
        };
      };

      # One-shot builds of plugin sources and guest variants.
      malboxToolchainImage = pkgs.dockerTools.buildLayeredImage {
        name = "ghcr.io/malboxsandbox/malbox-toolchain";
        tag = imageVersion;
        contents = runtimeContents ++ [
          rustToolchain
          pkgs.gcc
          pkgs.cmake
          pkgs.gnumake
          pkgs.pkg-config
          pkgs.protobuf
          mingwCc.cc
          mingwCc.bintools
          muslCc
        ];
        extraCommands = imageExtraCommands;
        config = {
          Entrypoint = [
            "${pkgs.tini}/bin/tini"
            "--"
          ];
          Cmd = [ "/bin/bash" ];
          Env =
            imageEnv
            ++ [ "CARGO_HOME=/var/cache/malbox/cargo" ]
            ++ lib.mapAttrsToList (name: value: "${name}=${value}") crossEnv;
          WorkingDir = "/etc/malbox";
          Labels = imageLabels;
        };
      };
    in
    {
      checks.${system} = {
        git-hooks = gitHooksCheck;
      };

      formatter.${system} = pkgs.nixfmt;

      packages.${system} = {
        inherit malbox;
        malbox-web = malboxWeb;
        malbox-python-sdk = malboxPythonSdk;
        malbox-image = malboxImage;
        malbox-toolchain-image = malboxToolchainImage;
      };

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

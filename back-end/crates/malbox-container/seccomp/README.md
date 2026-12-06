# Vendored seccomp profile

`podman-default.json` is `pkg/seccomp/seccomp.json` from
[containers/common](https://github.com/containers/common) at tag `v0.64.0`,
copied unmodified from
<https://raw.githubusercontent.com/containers/common/v0.64.0/pkg/seccomp/seccomp.json>.

malbox derives the seccomp profile for the container machinery provider from it at runtime
(`malbox_container::seccomp::malbox_profile`) by removing the syscalls in
`DENIED_SYSCALLS`, allowing `clone` only without namespace flags and failing
`clone3` with `ENOSYS`; the vendored file itself is never edited.

## License

containers/common is licensed under the Apache License, Version 2.0:

    Copyright The containers/common Authors.

    Licensed under the Apache License, Version 2.0 (the "License");
    you may not use this file except in compliance with the License.
    You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing, software
    distributed under the License is distributed on an "AS IS" BASIS,
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
    See the License for the specific language governing permissions and
    limitations under the License.

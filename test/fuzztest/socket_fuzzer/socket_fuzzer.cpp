/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "socket_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "socket.h"
#include "socket_fuzzer_util.h"

namespace OHOS {
namespace HiviewDFX {
constexpr int SOCKET_FLAGS[] = { 0, SOCK_NONBLOCK, SOCK_CLOEXEC, SOCK_NONBLOCK | SOCK_CLOEXEC };

void SocketFuzz(FuzzedDataProvider &fdp)
{
    Socket socket(fdp.PickValueInArray(SOCKET_TYPES) | fdp.PickValueInArray(SOCKET_FLAGS));
    if (fdp.ConsumeBool()) {
        socket.SetType(fdp.ConsumeIntegral<uint32_t>());
    }
    struct ucred cred = { fdp.ConsumeIntegral<pid_t>(), fdp.ConsumeIntegral<uid_t>(), fdp.ConsumeIntegral<gid_t>() };
    socket.SetCredential(cred);
    (void)socket.GetUid();
    (void)socket.GetPid();
    int fd = socket.GenerateFD();
    if (fd >= 0) {
        close(fd);
    }
    (void)socket.Create();
    (void)socket.Poll();
    ReleaseSocket(socket);
    (void)socket.SetHandler(socket.GenerateFD());
    ReleaseSocket(socket);
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::SocketFuzz(fdp);
    return 0;
}

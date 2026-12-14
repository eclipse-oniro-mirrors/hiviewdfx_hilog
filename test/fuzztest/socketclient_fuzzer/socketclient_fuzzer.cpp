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

#include "socketclient_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "socket_client.h"
#include "socket_fuzzer_util.h"

namespace OHOS {
namespace HiviewDFX {
void SocketClientFuzz(FuzzedDataProvider &fdp)
{
    SocketClient client(ConsumeSocketName(fdp, "fuzz_client_"), fdp.PickValueInArray(SOCKET_TYPES) | SOCK_NONBLOCK);
    (void)client.Create();
    (void)client.Connect();
    ReleaseSocket(client);
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::SocketClientFuzz(fdp);
    return 0;
}

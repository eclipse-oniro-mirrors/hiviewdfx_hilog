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

#include "socketserver_fuzzer.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "socket_client.h"
#include "socket_fuzzer_util.h"
#include "socket_server.h"

namespace OHOS {
namespace HiviewDFX {
constexpr unsigned int MAX_BACKLOG = 10;
constexpr size_t RECV_BUFFER_LEN = 256;

void ServerRecvFuzz(FuzzedDataProvider &fdp, SocketServer &server, int type)
{
    short outEvent = 0;
    (void)server.Poll(POLLIN, outEvent, std::chrono::milliseconds(0));
    if ((static_cast<uint16_t>(outEvent) & POLLIN) != 0 && type != SOCK_DGRAM) {
        int fd = server.Accept();
        if (fd >= 0) {
            close(fd);
        }
    }
    char buffer[RECV_BUFFER_LEN] = {0};
    (void)server.Recv(buffer, sizeof(buffer), MSG_DONTWAIT | (fdp.ConsumeBool() ? MSG_PEEK : 0));
    struct iovec iov = { buffer, sizeof(buffer) };
    struct msghdr hdr = {};
    hdr.msg_iov = &iov;
    hdr.msg_iovlen = 1;
    (void)server.RecvMsg(&hdr, MSG_DONTWAIT);
}

void SocketServerFuzz(FuzzedDataProvider &fdp)
{
    std::string name = ConsumeSocketName(fdp, "fuzz_server_");
    int type = fdp.PickValueInArray(SOCKET_TYPES);
    {
        SocketServer server(name, type);
        (void)server.Init();
        (void)server.Listen(fdp.ConsumeIntegralInRange<unsigned int>(1, MAX_BACKLOG));
        SocketClient client(name, type | SOCK_NONBLOCK);
        (void)client.Create();
        (void)client.Connect();
        std::string data = fdp.ConsumeRandomLengthString(MAX_SOCKET_DATA_LEN);
        (void)client.Write(data.c_str(), data.size());
        ServerRecvFuzz(fdp, server, type);
        ReleaseSocket(client);
    }
    RemoveSocketFile(name);
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::SocketServerFuzz(fdp);
    return 0;
}

#pragma once

#include "common/Config.h"

namespace netguard {

class ServiceHost;

int runServiceMode(int argc, char* argv[], const AppConfig& config, ServiceHost* host, bool enableWatchdog = true);

} // namespace netguard

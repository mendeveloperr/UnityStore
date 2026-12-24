#pragma once
#include <stdint.h>
int USPrepare(const uint8_t *bytes, int size, const char *password,
              const uint8_t *certificate, int certSize, const char *temporary,
              uint8_t *out, int capacity);
int USContent(const uint8_t *bytes, int size, uint8_t *out, int capacity);

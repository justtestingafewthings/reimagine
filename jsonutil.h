#ifndef REIMAGINE_JSONUTIL_H
#define REIMAGINE_JSONUTIL_H

#include "vendor/json.h"
#include <string.h>

static inline struct json_value_s *json_member(struct json_object_s *object,
                                               const char *name) {
  for (struct json_object_element_s *e = object->start; e; e = e->next)
    if (!strcmp(e->name->string, name))
      return e->value;
  return NULL;
}

static inline struct json_string_s *json_member_string(
    struct json_object_s *object, const char *name) {
  struct json_value_s *value = json_member(object, name);
  return value ? json_value_as_string(value) : NULL;
}

#endif

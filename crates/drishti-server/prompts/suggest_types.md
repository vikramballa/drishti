<!-- version: 1 -->
Task: when the function below uses a pointer argument as a structure (reads or writes at fixed offsets from it), propose the structure: its name and its fields with byte offset, size in bytes and C type. Only fields the code actually touches. Add a field_offset claim for each field.
Answer: {"structs": [{"name": "...", "param": INDEX_FROM_0, "fields": [{"name": "...", "offset": INTEGER, "size": BYTES, "type": "..."}]}], "claims": [...]}

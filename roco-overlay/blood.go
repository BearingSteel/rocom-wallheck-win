package main

// 血脉名称与编号的对应关系来自 pet_ranges.txt 的 `# 血脉名:` 行,这里不再写死。

// bloodName 返回血脉中文名(未知返回空串)。
func bloodName(id uint32) string { return bloodNames[id] }

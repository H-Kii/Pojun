package db

import "testing"

// 语义候选的标题相似度（批七 A9，内部版 v0.12.71 取长）：ASCII 词 + CJK bigram
// 的保守 Jaccard——只用于「疑似重复」提示，不参与自动合并，所以阈值宁缺勿滥。

func TestFindingTitleTokens(t *testing.T) {
	// ASCII 词（≥2 字符）+ CJK bigram；单字符词丢弃。
	toks := findingTitleTokens("Laravel APP_DEBUG DebugMode 泄露")
	if _, ok := toks["laravel"]; !ok {
		t.Fatal("应含小写化的 ASCII 词 laravel")
	}
	if _, ok := toks["app_debug"]; !ok {
		t.Fatal("应保留下划线词 app_debug")
	}
	if _, ok := toks["泄露"]; !ok {
		t.Fatal("应含 CJK bigram 泄露")
	}
	// 单字符 ASCII 词（如 "a"）不进 token 集。
	toks2 := findingTitleTokens("a b SQLi")
	if len(toks2) != 1 {
		t.Fatalf("单字符词应被丢弃，tokens=%v", toks2)
	}
	if findingTitleTokens("") == nil || len(findingTitleTokens("")) != 0 {
		t.Fatal("空串应返回空集")
	}
}

func TestFindingTitleJaccard(t *testing.T) {
	a := findingTitleTokens("Laravel APP_DEBUG 泄露")
	same := findingTitleTokens("laravel app_debug 泄露")
	if findingTitleJaccard(a, same) < 0.99 {
		t.Fatal("同标题不同大小写应全等")
	}
	b := findingTitleTokens("Struts2 OGNL RCE")
	if findingTitleJaccard(a, b) != 0 {
		t.Fatal("完全无交集的标题相似度应为 0")
	}
	// 部分重叠：两个共享「后台未授权」的标题应过 0.18 阈值（语义候选判定线）。
	c := findingTitleTokens("后台未授权访问")
	d := findingTitleTokens("管理后台未授权导致越权")
	if got := findingTitleJaccard(c, d); got < 0.18 {
		t.Fatalf("共享「未授权/后台」的标题相似度 %v 应≥0.18", got)
	}
	if findingTitleJaccard(findingTitleTokens(""), a) != 0 {
		t.Fatal("空集相似度应为 0")
	}
}

func TestInt64SlicesOverlap(t *testing.T) {
	if int64SlicesOverlap(nil, []int64{1}) {
		t.Fatal("空集不相交")
	}
	if !int64SlicesOverlap([]int64{1, 2}, []int64{3, 2}) {
		t.Fatal("应识别共享元素 2")
	}
	if int64SlicesOverlap([]int64{1, 2}, []int64{3, 4}) {
		t.Fatal("无共享元素不应误报")
	}
}

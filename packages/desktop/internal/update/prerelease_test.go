package update

import (
	"context"
	"strings"
	"testing"
)

// TestPrereleaseLabel 验证预发布标识解析（beta/rc 标注，避免把测试版误当正式版）。
func TestPrereleaseLabel(t *testing.T) {
	cases := []struct {
		version string
		want    string
	}{
		{"0.50.0", ""},
		{"1.0.0", ""},
		{"1.0.0-beta.1", "beta.1"},
		{"0.60.0-beta.2", "beta.2"},
		{"1.0.0-rc.1", "rc.1"},
		{"1.0.0-beta.1+build.5", "beta.1"}, // build 元数据去掉
		{"2.0.0-alpha", "alpha"},
	}
	for _, c := range cases {
		if got := prereleaseLabel(c.version); got != c.want {
			t.Errorf("prereleaseLabel(%q) = %q，期望 %q", c.version, got, c.want)
		}
	}
}

// TestParseVersionBeta 验证 ParseVersion 对 beta 版本丢后缀的行为（有意为之）：
// 让 0.50.0 用户能收到 1.0.0-beta.1 的提示，但界面靠 Prerelease 字段标注测试版。
func TestParseVersionBeta(t *testing.T) {
	got := ParseVersion("v1.0.0-beta.1")
	want := [3]int{1, 0, 0}
	if got != want {
		t.Errorf("ParseVersion(v1.0.0-beta.1) = %v，期望 %v", got, want)
	}
	if CompareVersion(got, [3]int{0, 50, 0}) <= 0 {
		t.Error("beta 版本应被判定为比 0.50.0 新（让用户收到提示）")
	}
}

// M-37：完整 SemVer 预发布比较，确保 1.0.0-beta.1 能收到 1.0.0-beta.2 和 1.0.0 更新，
// 同时正式版 1.0.0 不会回退到 1.0.0-beta.1，且 0.50.0 仍能收到 1.0.0-beta.1 提示。
func TestCompareSemverPrerelease(t *testing.T) {
	cases := []struct {
		a, b string
		sign int
	}{
		{"v1.0.0-beta.1", "0.50.0", 1},
		{"v1.0.0-beta.2", "1.0.0-beta.1", 1},
		{"v1.0.0-beta.10", "1.0.0-beta.2", 1},
		{"v1.0.0-rc.1", "1.0.0-beta.9", 1},
		{"v1.0.0", "1.0.0-beta.1", 1},
		{"v1.0.0-beta.1", "1.0.0", -1},
		{"desktop-v1.0.0-beta.2", "1.0.0-beta.1", 1},
		{"v1.0.0-beta.1+build.2", "1.0.0-beta.1+build.1", 0},
		{"v1.0.0", "1.0.0", 0},
	}
	for _, tc := range cases {
		got := CompareSemver(tc.a, tc.b)
		ok := (tc.sign > 0 && got > 0) || (tc.sign < 0 && got < 0) || (tc.sign == 0 && got == 0)
		if !ok {
			t.Errorf("CompareSemver(%q, %q) = %d, want sign %d", tc.a, tc.b, got, tc.sign)
		}
	}

	// parseReleases 应把 1.0.0 排在 1.0.0-beta.2 前面、beta.2 排在 beta.1 前面
	body := `[
		{"tag_name":"v1.0.0-beta.1","draft":false,"prerelease":false,"assets":[]},
		{"tag_name":"v1.0.0","draft":false,"prerelease":false,"assets":[]},
		{"tag_name":"v1.0.0-beta.2","draft":false,"prerelease":false,"assets":[]}
	]`
	rels, err := parseReleases(strings.NewReader(body))
	if err != nil || len(rels) != 3 {
		t.Fatalf("解析失败：%v (%d)", err, len(rels))
	}
	if rels[0].Version != "1.0.0" || rels[1].Version != "1.0.0-beta.2" || rels[2].Version != "1.0.0-beta.1" {
		t.Fatalf("预发布排序错误：%v / %v / %v", rels[0].Version, rels[1].Version, rels[2].Version)
	}

	// 端到端 Check()：beta.1 应检测到 beta.2 与 1.0.0 的更新
	assetBeta2 := platformAssetName("1.0.0-beta.2", true)
	srv := fakeGitHub(t, []any{
		releaseJSON("v1.0.0-beta.2", assetBeta2, false, false),
		releaseJSON("v1.0.0-beta.1", platformAssetName("1.0.0-beta.1", true), false, false),
	})
	withAPIBase(t, srv.URL)
	if res := Check(context.Background(), "1.0.0-beta.1"); res.Error != "" || !res.HasUpdate || res.Latest != "1.0.0-beta.2" {
		t.Fatalf("beta.1 应收到 beta.2 更新：%+v", res)
	}
}

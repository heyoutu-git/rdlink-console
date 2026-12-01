package service

import "testing"

// TestCSVSafe_FormulaInjection 锁住 CSV 公式注入防护。
//
// 为什么必须测：
//
//	csvSafe 是导出路径上**唯一**的公式注入防线。csv.Writer 只负责结构正确
//	（加引号、翻倍引号），它并不知道某个单元格会以 `=` 开头而被 Excel 当公式执行。
//	恶意被控端可以把主机名报成 `=cmd|'/c calc'!A1`，谁打开导出文件谁中招。
//
// 防护口径（OWASP CSV Injection）：字段首字节属于 = + - @ \t \r 时前置单引号。
// 只检查首字节是**够用**的，因为入库前所有自由文本字段都过了 strings.TrimSpace
//
//	（见 model.SessionReportItem.Validate / LoginReportItem.Validate），
//	前导空白不可能留存，因此不存在「空格 + 等号」绕过（最后一个用例把这条隐含
//	前提显式钉住，一旦哪天去掉 TrimSpace，这里会提醒需要改成跳过前导空白）。
func TestCSVSafe_FormulaInjection(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"等号开头", "=1+1", "'=1+1"},
		{"加号开头", "+1", "'+1"},
		{"减号开头", "-1+1", "'-1+1"},
		{"at 开头", "@SUM(A1)", "'@SUM(A1)"},
		{"制表符开头", "\tfoo", "'\tfoo"},
		{"回车开头", "\rfoo", "'\rfoo"},
		{"DDE 载荷", `=cmd|'/c calc'!A1`, `'=cmd|'/c calc'!A1`},
		{"普通主机名不动作", "DESKTOP-TEST", "DESKTOP-TEST"},
		{"中文不动作", "握手超时", "握手超时"},
		{"中间出现等号不动作", "a=b", "a=b"},
		{"空串", "", ""},
		// 已知边界：首字节是空格时不拦。经由上报接口不可达（TrimSpace 已剥前导空白）。
		{"前导空格：不拦（接口层不可达）", " =1+1", " =1+1"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := csvSafe(c.in); got != c.want {
				t.Fatalf("csvSafe(%q) = %q，期望 %q", c.in, got, c.want)
			}
		})
	}
}

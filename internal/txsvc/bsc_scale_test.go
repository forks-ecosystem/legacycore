package txsvc

import "testing"

// 8-значная шкала биржи должна одинаково работать для токенов с 18 и 6
// знаками. Ошибка в этой арифметике двигает суммы в 100 раз, поэтому
// проверяем оба направления для обоих случаев.
func TestErc20ScaleSixDecimals(t *testing.T) {
	c := NewBscErc20("USDTETH", "0xdAC17F958D2ee523a2206206994597C13D831ec7", 6)

	// 1 USDT = 1_000_000 base units = 100_000_000 units8.
	if got := c.baseToUnits8("0xf4240"); got != 100_000_000 {
		t.Fatalf("baseToUnits8(1 USDT) = %d, want 100000000", got)
	}
	if got := c.units8ToBase(100_000_000).Int64(); got != 1_000_000 {
		t.Fatalf("units8ToBase(1 USDT) = %d, want 1000000", got)
	}
}

func TestErc20ScaleEighteenDecimals(t *testing.T) {
	c := NewBscErc20("USDT", "0x55d3983262b92601669CA127e6b2313b6d8bE13e", 18)

	// 1 token = 1e18 base units = 1e8 units8.
	if got := c.baseToUnits8("0xde0b6b3a7640000"); got != 100_000_000 {
		t.Fatalf("baseToUnits8(1 token) = %d, want 100000000", got)
	}
	if got := c.units8ToBase(100_000_000).String(); got != "1000000000000000000" {
		t.Fatalf("units8ToBase(1 token) = %s, want 1e18", got)
	}
}

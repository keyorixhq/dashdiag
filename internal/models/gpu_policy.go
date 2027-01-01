package models

// GPU thresholds the collector needs as well as the verdict code: the
// collector sets Throttling and decides when to read the VRAM holders, so
// these live here and internal/analysis re-exports them (one source).

// GPU temperature thresholds (°C). Memory is HBM/GDDR, rated hotter than the die.
const (
	GPUTempEdgeWarnC     = 80
	GPUTempEdgeCritC     = 90
	GPUTempJunctionWarnC = 90
	GPUTempJunctionCritC = 100
	GPUTempMemWarnC      = 95
	GPUTempMemCritC      = 105
)

// GPU temperature plausibility bounds (°C): below the floor (including the
// 0 K "not reported" sentinel) or above the silicon ceiling is not a reading.
// internal/analysis tests that these equal its tempFloorC and TempCeilSilicon.
const (
	GPUTempFloorC = -40
	GPUTempCeilC  = 150
)

// VRAM pressure thresholds (% of the card's VRAM).
const (
	GPUVRAMWarnPct = 85
	GPUVRAMCritPct = 95
)

// VRAMPct is the device's VRAM use in percent: the larger of the MB-based and
// GB-based readings (the collectors fill both from the same numbers).
func (d GPUDevice) VRAMPct() float64 {
	return max(d.MemUsedPct, d.VRAMUsedPct)
}

// VRAMUsedBytes is the VRAM in use, in bytes, from the more precise reading.
func (d GPUDevice) VRAMUsedBytes() uint64 {
	if d.VRAMUsedGB > 0 {
		return uint64(d.VRAMUsedGB * (1 << 30))
	}
	if d.MemUsedMB > 0 {
		return uint64(d.MemUsedMB) << 20
	}
	return 0
}

// PowerCapIsMax reports a power cap equal to the hardware maximum. The two
// are integer microwatts (AMD) or centiwatts (NVIDIA); allow rounding.
func (d GPUDevice) PowerCapIsMax() bool {
	return d.TDPMaxW > 0 && d.TDPLimitW > 0 && d.TDPLimitW >= d.TDPMaxW-0.5
}

// PowerCapBelowMax reports a power cap set below the hardware maximum.
func (d GPUDevice) PowerCapBelowMax() bool {
	return d.TDPMaxW > 0 && d.TDPLimitW > 0 && d.TDPLimitW < d.TDPMaxW-0.5
}

// PowerCapNormal reports a GPU drawing at its power cap where that cap is
// already the hardware maximum and every temperature is below its WARN
// threshold: a healthy card under full load, with no cap left to raise. A cap
// below the maximum, a hot sensor, or an unknown maximum is not normal.
// Throttling is read as well so a device decoded from a report written before
// AtPowerLimit existed is judged as it was then.
func (d GPUDevice) PowerCapNormal() bool {
	if !d.AtPowerLimit && !d.Throttling {
		return false
	}
	return d.PowerCapIsMax() && d.tempsBelowWarn()
}

// tempsBelowWarn reports every temperature sensor plausible and below its
// WARN threshold. An absent sensor reads 0 and counts as below.
func (d GPUDevice) tempsBelowWarn() bool {
	for _, s := range []struct{ c, warn int }{
		{d.TempC, GPUTempEdgeWarnC},
		{d.TempJunctionC, GPUTempJunctionWarnC},
		{d.TempMemC, GPUTempMemWarnC},
	} {
		if s.c < GPUTempFloorC || s.c > GPUTempCeilC || s.c >= s.warn {
			return false
		}
	}
	return true
}

// SettlePower sets AtPowerLimit from the draw (TDPCurrentW) and the cap, and Throttling
// from AtPowerLimit and PowerCapNormal. The collectors call it once every
// power and temperature field is read.
func (d *GPUDevice) SettlePower() {
	d.AtPowerLimit = d.TDPLimitW > 0 && d.TDPCurrentW >= 0.95*d.TDPLimitW
	d.Throttling = false // PowerCapNormal reads it
	d.Throttling = d.AtPowerLimit && !d.PowerCapNormal()
}

// VRAM held by no listed process counts as "no owner" only when it is at
// least GPUUnownedMinFrac of the VRAM in use and at least GPUUnownedMinBytes:
// the driver, firmware and display reserve some memory no process holds.
const (
	GPUUnownedMinFrac  = 0.25
	GPUUnownedMinBytes = 2 << 30
)

// GPUHolderSums adds up a card's holder list.
type GPUHolderSums struct {
	Recognised   uint64 // held by a recognised inference server
	Unrecognised uint64 // held by any other listed process
	UnknownSize  int    // holders whose size the driver did not report
	Unowned      uint64 // in use but held by no listed process (>= 0)
}

// HolderSums adds up Holders against the VRAM in use.
func (d GPUDevice) HolderSums() GPUHolderSums {
	var s GPUHolderSums
	for _, h := range d.Holders {
		switch {
		case h.Bytes == nil:
			s.UnknownSize++
		case h.Server != "":
			s.Recognised += *h.Bytes
		default:
			s.Unrecognised += *h.Bytes
		}
	}
	if used, held := d.VRAMUsedBytes(), s.Recognised+s.Unrecognised; used > held {
		s.Unowned = used - held
	}
	return s
}

// HoldersUnownedLarge reports a complete holder list that leaves a large
// part of the VRAM in use without an owner. Only a complete list can say so.
func (d GPUDevice) HoldersUnownedLarge() bool {
	if d.HoldersStatus != GPUHoldersComplete {
		return false
	}
	s := d.HolderSums()
	return s.Unowned >= GPUUnownedMinBytes && float64(s.Unowned) >= GPUUnownedMinFrac*float64(d.VRAMUsedBytes())
}

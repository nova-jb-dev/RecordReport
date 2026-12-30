//go:build windows

package ui

import (
	"math"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32                  = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx     = ole32.NewProc("CoInitializeEx")
	procCoUninitialize     = ole32.NewProc("CoUninitialize")
	procCoCreateInstance   = ole32.NewProc("CoCreateInstance")
	user32                 = windows.NewLazySystemDLL("user32.dll")
	procCreateIconIndirect = user32.NewProc("CreateIconIndirect")
	procDestroyIcon        = user32.NewProc("DestroyIcon")
	gdi32                  = windows.NewLazySystemDLL("gdi32.dll")
	procCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	procCreateBitmap       = gdi32.NewProc("CreateBitmap")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
)

var (
	clsidTaskbarList = windows.GUID{
		Data1: 0x56FDF344,
		Data2: 0xFD6D,
		Data3: 0x11D0,
		Data4: [8]byte{0x95, 0x8A, 0x00, 0x60, 0x97, 0xC9, 0xA0, 0x90},
	}
	iidITaskbarList3 = windows.GUID{
		Data1: 0xEA1AFB91,
		Data2: 0x9E28,
		Data3: 0x4B86,
		Data4: [8]byte{0x90, 0xE9, 0x9E, 0x9F, 0x8A, 0x5E, 0xEF, 0xAF},
	}
)

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type iconInfo struct {
	FIcon    uint32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

type taskbarList3Vtbl struct {
	QueryInterface        uintptr
	AddRef                uintptr
	Release               uintptr
	HrInit                uintptr
	AddTab                uintptr
	DeleteTab             uintptr
	ActivateTab           uintptr
	SetActiveAlt          uintptr
	MarkFullscreenWindow  uintptr
	SetProgressValue      uintptr
	SetProgressState      uintptr
	RegisterTab           uintptr
	UnregisterTab         uintptr
	SetTabOrder           uintptr
	SetTabActive          uintptr
	ThumbBarAddButtons    uintptr
	ThumbBarUpdateButtons uintptr
	ThumbBarSetImageList  uintptr
	SetOverlayIcon        uintptr
}

type iTaskbarList3 struct {
	vtbl *taskbarList3Vtbl
}

var (
	redDotMu    sync.Mutex
	redDotHIcon uintptr
)

// SetWindowsTaskbarUpdateDot sets or clears a red-dot overlay icon on hwnd via Windows ITaskbarList3.SetOverlayIcon.
func SetWindowsTaskbarUpdateDot(hwnd uintptr, show bool) {
	if hwnd == 0 {
		return
	}
	// COM calls must run on a thread locked to an OS thread.
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(done)

		const coinitApartmentThreaded = 0x2
		hrInit, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
		if hrInit == 0 || hrInit == 1 {
			defer func() { _, _, _ = procCoUninitialize.Call() }()
		}

		const clsctxInprocServer = 0x1
		var tbl *iTaskbarList3
		hr, _, _ := procCoCreateInstance.Call(
			uintptr(unsafe.Pointer(&clsidTaskbarList)),
			0,
			clsctxInprocServer,
			uintptr(unsafe.Pointer(&iidITaskbarList3)),
			uintptr(unsafe.Pointer(&tbl)),
		)
		if hr != 0 || tbl == nil {
			return
		}
		defer func() { _, _, _ = syscall.SyscallN(tbl.vtbl.Release, uintptr(unsafe.Pointer(tbl))) }()

		hr, _, _ = syscall.SyscallN(tbl.vtbl.HrInit, uintptr(unsafe.Pointer(tbl)))
		if hr != 0 {
			return
		}

		var hIcon uintptr
		var descPtr uintptr
		if show {
			hIcon = getOrCreateRedDotIcon()
			if hIcon == 0 {
				return
			}
			if desc, err := windows.UTF16PtrFromString("Update available"); err == nil {
				descPtr = uintptr(unsafe.Pointer(desc))
			}
		}
		_, _, _ = syscall.SyscallN(
			tbl.vtbl.SetOverlayIcon,
			uintptr(unsafe.Pointer(tbl)),
			hwnd,
			hIcon,
			descPtr,
		)
	}()
	<-done
}

func getOrCreateRedDotIcon() uintptr {
	redDotMu.Lock()
	defer redDotMu.Unlock()
	if redDotHIcon != 0 {
		return redDotHIcon
	}
	const size = 64
	bmi := bitmapInfoHeader{
		BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		BiWidth:       size,
		BiHeight:      -size, // top-down DIB
		BiPlanes:      1,
		BiBitCount:    32,
		BiCompression: 0, // BI_RGB
	}
	var bits unsafe.Pointer
	hColor, _, _ := procCreateDIBSection.Call(
		0,
		uintptr(unsafe.Pointer(&bmi)),
		0,
		uintptr(unsafe.Pointer(&bits)),
		0,
		0,
	)
	if hColor == 0 || bits == nil {
		return 0
	}
	defer func() { _, _, _ = procDeleteObject.Call(hColor) }()

	pixels := unsafe.Slice((*uint32)(bits), size*size)
	cx, cy := float64(size)/2.0, float64(size)/2.0
	radius := 23.0
	const samples = 4
	const invSamples = 1.0 / float64(samples)
	const maxHits = samples * samples
	// Clean solid crimson-red dot (#EF4444) with smooth 4x4 supersampled anti-aliasing and no white ring.
	const redRGB uint32 = 0x00EF4444
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			hits := 0
			for sy := 0; sy < samples; sy++ {
				py := float64(y) + (float64(sy)+0.5)*invSamples - cy
				for sx := 0; sx < samples; sx++ {
					px := float64(x) + (float64(sx)+0.5)*invSamples - cx
					if math.Hypot(px, py) <= radius {
						hits++
					}
				}
			}
			if hits == 0 {
				pixels[y*size+x] = 0x00000000
				continue
			}
			alpha := uint32((hits*255 + maxHits/2) / maxHits)
			pixels[y*size+x] = (alpha << 24) | redRGB
		}
	}

	hMask, _, _ := procCreateBitmap.Call(size, size, 1, 1, 0)
	if hMask == 0 {
		return 0
	}
	defer func() { _, _, _ = procDeleteObject.Call(hMask) }()

	ii := iconInfo{
		FIcon:    1,
		HbmMask:  hMask,
		HbmColor: hColor,
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	if hIcon != 0 {
		redDotHIcon = hIcon
	}
	return redDotHIcon
}

// CleanupWindowsTaskbarIcon releases the cached red-dot HICON on shutdown.
func CleanupWindowsTaskbarIcon() {
	redDotMu.Lock()
	defer redDotMu.Unlock()
	if redDotHIcon != 0 {
		_, _, _ = procDestroyIcon.Call(redDotHIcon)
		redDotHIcon = 0
	}
}

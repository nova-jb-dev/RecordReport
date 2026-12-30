package main

import (
	"context"
	"embed"
	"log"
	"net/http"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/appinfo"
	"github.com/nova-jb-dev/RecordReport/internal/apppaths"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/logging"
	"github.com/nova-jb-dev/RecordReport/internal/store"
	"github.com/nova-jb-dev/RecordReport/internal/ui"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed THIRD_PARTY_NOTICES.md
var thirdPartyNotices string

//go:embed update-keys.txt
var embeddedUpdateKeys string

const strictCSP = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"

func cspMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", strictCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

type wailsHost struct {
	app *application.App
	win *application.WebviewWindow
}

func (h *wailsHost) EmitEvent(name string, data any) {
	if h.app != nil {
		h.app.Event.Emit(name, data)
	}
}

func (h *wailsHost) OpenFile(opts ui.FileDialogOpts) (string, error) {
	dlg := h.app.Dialog.OpenFile().SetTitle(opts.Title).AttachToWindow(h.win)
	for _, f := range opts.Filters {
		dlg.AddFilter(f.DisplayName, f.Pattern)
	}
	return dlg.PromptForSingleSelection()
}

func (h *wailsHost) OpenFiles(opts ui.FileDialogOpts) ([]string, error) {
	dlg := h.app.Dialog.OpenFile().SetTitle(opts.Title).AttachToWindow(h.win)
	for _, f := range opts.Filters {
		dlg.AddFilter(f.DisplayName, f.Pattern)
	}
	return dlg.PromptForMultipleSelection()
}

func (h *wailsHost) SaveFile(opts ui.FileDialogOpts) (string, error) {
	filters := make([]application.FileFilter, 0, len(opts.Filters))
	for _, f := range opts.Filters {
		filters = append(filters, application.FileFilter{
			DisplayName: f.DisplayName,
			Pattern:     f.Pattern,
		})
	}
	dlg := h.app.Dialog.SaveFileWithOptions(&application.SaveFileDialogOptions{
		Title:                opts.Title,
		Filename:             opts.DefaultName,
		CanCreateDirectories: true,
		Filters:              filters,
		Window:               h.win,
	})
	return dlg.PromptForSingleSelection()
}

func (h *wailsHost) CloseWindow() {
	if h.win != nil {
		h.win.Close()
	}
}

func (h *wailsHost) OpenURL(rawURL string) error {
	if h.app == nil {
		return nil
	}
	return h.app.Browser.OpenURL(rawURL)
}

func (h *wailsHost) SetTaskbarUpdateDot(show bool) {
	if h.win == nil {
		return
	}
	hwnd := uintptr(h.win.NativeWindow())
	if hwnd != 0 {
		ui.SetWindowsTaskbarUpdateDot(hwnd, show)
	}
}

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	paths, err := apppaths.Resolve()
	if err != nil {
		log.Fatal(err)
	}
	if err := paths.EnsureDirs(); err != nil {
		log.Fatal(err)
	}

	logger, logWriter, err := logging.NewLogger(paths.LogDir)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = logWriter.Close() }()

	clk := clock.RealClock{}
	st, err := store.Open(ctx, paths.DBPath, paths.BackupDir, clk)
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		// Ordered shutdown happens after backend declaration below; keep Close guarded cleanly.
		_ = st.Close()
	}()

	resolver := dnsx.New(dnsx.Config{})
	backend := ui.NewBackend(ctx, st, resolver, clk, logger, paths)
	backend.SetThirdPartyNotices(thirdPartyNotices)
	if uerr := backend.ConfigureUpdater(embeddedUpdateKeys); uerr != nil {
		logger.Error("configure updater failed", "err", uerr)
	}
	defer func() {
		backend.Shutdown(2 * time.Second)
		_ = st.Close()
	}()

	dashSvc := ui.NewDashboardService(backend)
	checkSvc := ui.NewCheckService(backend)
	domainSvc := ui.NewDomainService(backend)
	reportSvc := ui.NewReportService(backend)
	settingsSvc := ui.NewSettingsService(backend)

	var mainWin *application.WebviewWindow
	app := application.New(application.Options{
		Name:        appinfo.Name,
		Description: appinfo.Description,
		Services: []application.Service{
			application.NewService(dashSvc),
			application.NewService(checkSvc),
			application.NewService(domainSvc),
			application.NewService(reportSvc),
			application.NewService(settingsSvc),
		},
		Assets: application.AssetOptions{
			Handler:    application.AssetFileServerFS(assets),
			Middleware: cspMiddleware,
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "dev.brackley.recordreport",
			OnSecondInstanceLaunch: func(_ application.SecondInstanceData) {
				if mainWin != nil {
					mainWin.Show()
					mainWin.Focus()
				}
			},
		},
		OnShutdown: func() {
			cancel()
			backend.Shutdown(2 * time.Second)
			_ = st.Close()
		},
	})

	winTheme := application.SystemDefault
	if appMode, found, err := st.GetSetting(ctx, "appearance"); err == nil && found {
		switch appMode {
		case "dark":
			winTheme = application.Dark
		case "light":
			winTheme = application.Light
		}
	}

	mainWin = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:          appinfo.Name,
		Width:          1180,
		Height:         760,
		MinWidth:       720,
		MinHeight:      540,
		URL:            "/",
		EnableFileDrop: true,
		Windows: application.WindowsWindow{
			Theme: winTheme,
		},
	})

	backend.SetHost(&wailsHost{app: app, win: mainWin})
	backend.StartUpdateScheduler()

	mainWin.OnWindowEvent(events.Common.WindowShow, func(_ *application.WindowEvent) {
		backend.SyncTaskbarUpdateDot()
	})

	mainWin.OnWindowEvent(events.Common.WindowFilesDropped, func(e *application.WindowEvent) {
		files := e.Context().DroppedFiles()
		go reportSvc.HandleDroppedFiles(backend.ActiveReportDomain(), files)
	})

	mainWin.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if !backend.IsUpdateInstalling() && backend.HasUnsavedChanges() {
			e.Cancel()
			app.Event.Emit("app:confirm-close", true)
		}
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}

// OrdonnanzWidgetsBundle.swift — WidgetKit extension entry point. The widget is available on
// macOS 14+; the Control Center/menu bar control is compiled and exposed only on macOS 26+.

import SwiftUI
import WidgetKit

@main
struct OrdonnanzWidgetsBundle: WidgetBundle {
    var body: some Widget {
        OrdonnanzConnectionWidget()
        if #available(macOS 26.0, *) {
            OrdonnanzConnectionControl()
        }
    }
}

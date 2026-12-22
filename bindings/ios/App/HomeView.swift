import SwiftUI

struct HomeView: View {
    @StateObject private var model = TunnelViewModel()
    @State private var link = ""

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    statusCard
                    profileCard
                    if let error = model.state.error {
                        errorCard(error)
                    }
                }
                .padding(20)
            }
            .background(Color(red: 0.97, green: 0.96, blue: 0.94))
            .navigationTitle("Ordonnanz")
        }
    }

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(TunnelStatusText.label(for: model.state.state))
                .font(.title3.weight(.semibold))
            Text("The tunnel is owned by the Network Extension provider; the app owns profiles, status and permission.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            if let network = model.state.network {
                Text("Network: \(network)").font(.footnote)
            }
            Button(model.state.state == .connected ? "Disconnect" : "Connect") {
                if model.state.state == .connected {
                    model.disconnect()
                } else {
                    model.connect()
                }
            }
            .buttonStyle(.borderedProminent)
            .frame(maxWidth: .infinity, minHeight: 48)
        }
        .padding(18)
        .background(.white, in: RoundedRectangle(cornerRadius: 18))
    }

    private var profileCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Profile").font(.headline)
            Text("Active tag: \(model.state.profileTag)").font(.subheadline)
            TextEditor(text: $link)
                .frame(minHeight: 96)
                .overlay(alignment: .topLeading) {
                    if link.isEmpty {
                        Text("Paste a VLESS / share link")
                            .foregroundStyle(.secondary)
                            .padding(.top, 8)
                            .padding(.leading, 5)
                            .allowsHitTesting(false)
                    }
                }
            Button("Import profile") {
                model.importProfile(link)
                link = ""
            }
            .buttonStyle(.bordered)
            .disabled(link.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        .padding(18)
        .background(.white, in: RoundedRectangle(cornerRadius: 18))
    }

    private func errorCard(_ error: UiError) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Error \(error.code)").font(.headline)
            Text(error.message).font(.subheadline)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red.opacity(0.12), in: RoundedRectangle(cornerRadius: 14))
    }
}
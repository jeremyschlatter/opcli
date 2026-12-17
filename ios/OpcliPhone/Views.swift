import SwiftUI

struct RequestsView: View {
    @Environment(AppModel.self) private var model
    @State private var showSettings = false

    var body: some View {
        NavigationStack {
            List {
                if model.requests.isEmpty {
                    ContentUnavailableView(
                        "No requests",
                        systemImage: "lock.shield",
                        description: Text(model.connected
                            ? "Requests for secrets from your Mac show up here."
                            : "Connecting to your Mac…")
                    )
                    .listRowBackground(Color.clear)
                } else {
                    ForEach(model.requests) { request in
                        RequestCard(request: request)
                    }
                }
            }
            .navigationTitle("opcli")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Image(systemName: model.connected ? "circle.fill" : "circle")
                        .foregroundStyle(model.connected ? .green : .secondary)
                        .font(.caption)
                        .accessibilityLabel(model.connected ? "Connected" : "Not connected")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Settings", systemImage: "gearshape") { showSettings = true }
                }
            }
            .refreshable { await model.updateSnapshot() }
            .sheet(isPresented: $showSettings) { SettingsView() }
        }
    }
}

struct RequestCard: View {
    @Environment(AppModel.self) private var model
    let request: PendingRequest

    private var who: String {
        switch request.scope.agent {
        case "claude": "Claude Code"
        case "codex": "Codex"
        default: "Terminal tab"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label(who, systemImage: request.scope.agent == nil ? "terminal" : "sparkles")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(request.host).font(.caption).foregroundStyle(.secondary)
            }
            if !request.scope.title.isEmpty {
                Text(request.scope.title).font(.headline)
            }
            Text("started \(request.scope.started, style: .relative) ago")
                .font(.caption).foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 4) {
                Text(request.command).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                ForEach(request.refs, id: \.self) { ref in
                    Text(ref).font(.callout.monospaced()).textSelection(.enabled)
                }
            }
            if let invoker = request.invoker, !invoker.isEmpty {
                Text(invoker)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
            }
            if let problem = request.problem {
                Label(problem, systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(.orange)
            }
            HStack {
                Button(role: .destructive) {
                    Task { await model.answer(request, approve: false) }
                } label: {
                    Text("Decline").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                Button {
                    Task { await model.answer(request, approve: true) }
                } label: {
                    Text("Approve").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(request.problem != nil)
            }
            .disabled(model.busy.contains(request.id))
            .padding(.top, 4)
        }
        .padding(.vertical, 6)
    }
}

struct PairView: View {
    @Environment(AppModel.self) private var model
    @State private var pairing = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    PublicKeyRow(key: model.publicKey)
                } header: {
                    Text("This phone's key")
                } footer: {
                    Text("Put it in the file you pass to `opcli remote serve --phone-key` on your Mac.")
                }
                Section {
                    TextEditor(text: $pairing)
                        .font(.caption.monospaced())
                        .frame(minHeight: 160)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button("Paste", systemImage: "doc.on.clipboard") {
                        pairing = UIPasteboard.general.string ?? ""
                    }
                } header: {
                    Text("Pairing")
                } footer: {
                    Text("JSON with the Mac's address, its key, the exporter's key, and your accounts' keys.")
                }
                Button("Pair") {
                    do {
                        try model.pair(pairing)
                        UIPasteboard.general.string = ""
                    } catch {
                        model.lastError = error.localizedDescription
                    }
                }
                .disabled(pairing.isEmpty)
            }
            .navigationTitle("Pair with your Mac")
        }
    }
}

struct PublicKeyRow: View {
    let key: String
    var body: some View {
        HStack {
            Text(key).font(.caption.monospaced()).textSelection(.enabled)
            Spacer()
            Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = key }
                .labelStyle(.iconOnly)
        }
    }
}

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var confirmUnpair = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Snapshot") {
                    if let s = model.snapshot {
                        LabeledContent("Made", value: s.created.formatted(.relative(presentation: .named)))
                        LabeledContent("On", value: s.exporter)
                        ForEach(s.accounts ?? []) { a in
                            VStack(alignment: .leading) {
                                Text(a.email.isEmpty ? a.uuid : a.email)
                                Text("\(a.vaults) vaults, \(a.items) items" + (a.has_key ? "" : " · no key"))
                                    .font(.caption).foregroundStyle(a.has_key ? Color.secondary : Color.orange)
                            }
                        }
                    } else {
                        Text("None yet").foregroundStyle(.secondary)
                    }
                    Button("Fetch from Mac") { Task { await model.updateSnapshot() } }
                }
                Section("This phone's key") {
                    PublicKeyRow(key: model.publicKey)
                }
                Section {
                    Button("Unpair", role: .destructive) { confirmUnpair = true }
                }
            }
            .navigationTitle("Settings")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
            .confirmationDialog("Unpair from the Mac? This phone forgets its account keys and snapshot.",
                                isPresented: $confirmUnpair, titleVisibility: .visible) {
                Button("Unpair", role: .destructive) {
                    model.unpair()
                    dismiss()
                }
            }
        }
    }
}

import { invoke } from "@tauri-apps/api/core";
import { parseKnowledge, type KnowledgeStatus } from "../knowledge";

class KnowledgeStore {
  status = $state<KnowledgeStatus | null>(null);

  // Any failure (older agent, agent down, not inside Tauri) just leaves the sections hidden.
  async load() {
    try {
      const resp: unknown = await invoke("get_knowledge_status");
      const result = (resp as Record<string, unknown> | null)?.result ?? resp;
      this.status = parseKnowledge(result);
    } catch {
      this.status = null;
    }
  }
}

export const knowledge = new KnowledgeStore();

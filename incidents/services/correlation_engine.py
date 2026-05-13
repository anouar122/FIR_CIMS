from django.contrib.contenttypes.models import ContentType
from incidents.models import Incident
from fir_artifacts.models import Artifact


def _threat_color(score):
    """Map a 0-100 threat score to a hex color."""
    if score >= 75:
        return "#ef4444"   # Critical — red
    elif score >= 50:
        return "#f97316"   # High — orange
    elif score >= 25:
        return "#f59e0b"   # Medium — amber
    else:
        return "#64748b"   # Low — slate gray


class CorrelationEngine:
    """
    Identifies relationships between incidents based on shared technical indicators (artifacts).
    Provides colour-coded graph data for the 'Blast Radius' visualisation.
    """

    def get_related_incidents(self, incident):
        """Returns incidents that share at least one artifact with the given incident."""
        related = set()
        try:
            artifacts = Artifact.objects.filter(incidents=incident)
            for art in artifacts:
                for other in art.incidents.exclude(id=incident.id):
                    related.add(other)
        except Exception:
            pass
        return list(related)

    # ------------------------------------------------------------------
    # Graph Data (vis-network compatible)
    # ------------------------------------------------------------------

    def get_correlation_graph_data(self, incident):
        """
        Generates a vis-network compatible JSON structure.

        Node groups:
        - "current"  : the incident being viewed (blue, large)
        - "related"  : other incidents sharing artifacts (slate, medium)
        - "artifact" : technical indicators (colour varies with threat_score)
        """
        nodes_dict = {}
        edges = []

        # ── Central Incident Node ──────────────────────────────────────
        current_id = f"inc_{incident.id}"
        nodes_dict[current_id] = {
            "id": current_id,
            "label": f"#{incident.id}",
            "title": f"<b>Incident #{incident.id}</b><br>{incident.subject[:80]}",
            "group": "current",
            "size": 32,
            "font": {"size": 14, "bold": True},
            "color": {
                "background": "#3b82f6",
                "border": "#1d4ed8",
                "highlight": {"background": "#60a5fa", "border": "#1d4ed8"},
            },
            "shadow": True,
        }

        # ── Artifacts ──────────────────────────────────────────────────
        try:
            artifacts = incident.artifacts.all()
        except Exception:
            artifacts = []

        for art in artifacts:
            art_node_id = f"art_{art.id}"
            score = getattr(art, 'threat_score', 0) or 0
            art_color = _threat_color(score)

            # Build a rich hover tooltip
            ctx = getattr(art, 'intel_context', None) or {}
            status = ctx.get('status', 'UNKNOWN')
            source = ctx.get('source', 'Not enriched')
            tooltip = (
                f"<b>{art.type.upper()}: {art.value}</b><br>"
                f"Threat Score: <b>{score}%</b><br>"
                f"Status: {status}<br>"
                f"Source: {source}"
            )

            # Truncate label for readability
            label_val = art.value if len(art.value) <= 18 else art.value[:15] + "…"

            if art_node_id not in nodes_dict:
                nodes_dict[art_node_id] = {
                    "id": art_node_id,
                    "label": f"{art.type.upper()}\n{label_val}",
                    "title": tooltip,
                    "group": "artifact",
                    "size": 18 + min(score // 10, 12),   # bigger for higher threat
                    "color": {
                        "background": art_color,
                        "border": art_color,
                        "highlight": {"background": art_color, "border": "#fff"},
                    },
                    "threat_score": score,
                }

            edges.append({
                "from": current_id,
                "to": art_node_id,
                "label": "contains",
                "color": {"color": "#475569", "highlight": "#94a3b8"},
                "width": 1.5,
                "dashes": False,
            })

            # ── Related Incidents via shared artifact ──────────────────
            # Try via the FIR linkable manager's relations
            try:
                related_objects = art.incidents.exclude(id=incident.id)
                for other_inc in related_objects:
                    other_id = f"inc_{other_inc.id}"
                    if other_id not in nodes_dict:
                        nodes_dict[other_id] = {
                            "id": other_id,
                            "label": f"#{other_inc.id}",
                            "title": (
                                f"<b>Related Incident #{other_inc.id}</b><br>"
                                f"{other_inc.subject[:80]}<br>"
                                f"Status: {other_inc.status}<br>"
                                f"Category: {other_inc.category}"
                            ),
                            "group": "related",
                            "size": 22,
                            "color": {
                                "background": "#7c3aed",
                                "border": "#5b21b6",
                                "highlight": {"background": "#a78bfa", "border": "#5b21b6"},
                            },
                        }
                    edges.append({
                        "from": art_node_id,
                        "to": other_id,
                        "label": "shared",
                        "color": {"color": "#7c3aed", "highlight": "#a78bfa"},
                        "width": 2,
                        "dashes": True,
                    })
            except Exception:
                pass

        return {
            "nodes": list(nodes_dict.values()),
            "edges": edges,
            "meta": {
                "incident_id": incident.id,
                "artifact_count": len([n for n in nodes_dict if n.startswith("art_")]),
                "related_count": len([n for n in nodes_dict if n.startswith("inc_") and n != current_id]),
            }
        }

package network.upn.android;

/**
 * Pure-Java scoring of the physical networks under the VPN (review H14).
 *
 * <p>Android reports every non-VPN internet network to the callback on older
 * releases, so reacting to whichever network was reported last could move the
 * tunnel to a secondary network (e.g. mobile data while Wi-Fi is still up).
 * The service therefore tracks the reported networks and asks this class which
 * one is best: a validated network always wins, then Ethernet over Wi-Fi over
 * cellular, and a tie keeps the first candidate. With no usable candidate the
 * current session is left alone until a network returns.
 */
final class UnderlyingNetworkPolicy {
    /** Score of a candidate that cannot carry the tunnel (the VPN itself, or no INTERNET). */
    static final int UNUSABLE = -1;
    static final int VALIDATED_BONUS = 100;
    static final int ETHERNET_BONUS = 30;
    static final int WIFI_BONUS = 20;
    static final int CELLULAR_BONUS = 10;

    private UnderlyingNetworkPolicy() {
    }

    /** Score of one usable candidate; higher is better. */
    static int score(boolean validated, boolean ethernet, boolean wifi, boolean cellular) {
        int score = 0;
        if (validated) {
            score += VALIDATED_BONUS;
        }
        if (ethernet) {
            score += ETHERNET_BONUS;
        } else if (wifi) {
            score += WIFI_BONUS;
        } else if (cellular) {
            score += CELLULAR_BONUS;
        }
        return score;
    }

    /**
     * Index of the best usable candidate (highest score, first one on a tie),
     * or -1 when every entry is {@link #UNUSABLE} or the list is empty.
     */
    static int bestIndex(int[] scores) {
        if (scores == null) {
            return -1;
        }
        int best = -1;
        int bestScore = UNUSABLE;
        for (int i = 0; i < scores.length; i++) {
            if (scores[i] > bestScore) {
                bestScore = scores[i];
                best = i;
            }
        }
        return best;
    }
}

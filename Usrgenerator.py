import itertools

def generer_wordlist():
    nom_fichier = input("Entrez le nom du fichier de sortie (ex: ma_liste.txt) : ")

    if not nom_fichier.endswith('.txt'):
        nom_fichier += '.txt'
    
    print("\nGénération en cours... Veuillez patienter.")

    alphabet = "abcdefghijklmnopqrstuvwxyz"

    with open(nom_fichier, 'w', encoding='utf-8') as fichier:

        for combinaison in itertools.product(alphabet, repeat=4):
            mot = "".join(combinaison)
            fichier.write(mot + "\n")
            
    print(raise_success := f"Succès ! 456 976 combinaisons ont été enregistrées dans '{nom_fichier}'.")
    
if __name__ == "__main__":
    generer_wordlist()

import itertools

def generer_wordlist_chiffres():
    nom_fichier = input("Entrez le nom du fichier de sortie (ex: ma_liste_chiffres.txt) : ")
    
    if not nom_fichier.endswith('.txt'):
        nom_fichier += '.txt'
    
    print("\nGénération en cours... Veuillez patienter.")

    chiffres = "0123456789"
    with open(nom_fichier, 'w', encoding='utf-8') as fichier:
        for combinaison in itertools.product(chiffres, repeat=4):
            nombre = "".join(combinaison)
            fichier.write(nombre + "\n")
            
    print(f"Succès ! 10 000 combinaisons ont été enregistrées dans '{nom_fichier}'.")

if __name__ == "__main__":
    generer_wordlist_chiffres()
